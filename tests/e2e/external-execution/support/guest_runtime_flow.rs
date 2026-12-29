//! The guest runtime flow through the daemon's public services: a verifier
//! runtime tree and a guest owner tree staged before the node starts, then,
//! on the running node, the guest tree captured through a retained-product
//! producer, imported, bound and qualified by a verifier launch. Every
//! identity a signed placement binding carries afterwards is the daemon's own
//! answer.
//!
//! Include beside `public_qualification`, `guest_runtime_producer`,
//! `runtime_qualification`, `candidate_authoring` and
//! `qualification_fixture_node` in a daemon integration test crate.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use ryeosd::test_support::DaemonHarness;
use ryeosd::test_support::fast_fixture::FastFixture;
use serde_json::json;

use crate::qualification_fixture_node::{RuntimeBinaries, install_runtime_files};
use crate::runtime_qualification::{
    self, GUEST_RUNTIME_RELATIONSHIP, GUEST_RUNTIME_REQUIRED_CLAIMS, GUEST_RUNTIME_VERIFIER_REF,
    GuestProductStorage,
};
use crate::{candidate_authoring, guest_runtime_producer, public_qualification};

pub const OWNER_MEMBER: &str = "bin/ryeos-external-guest-occurrence-owner";
/// The bytes the guest owner executable carries; the capture's member digest
/// must equal this file's digest for the qualified tree to be the one staged.
pub const OWNER_MARKER: &[u8] = b"#!/bin/sh\n# synthetic guest occurrence owner marker\nexit 0\n";

pub fn synthetic(name: &str) -> Result<PathBuf> {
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
pub fn guest_owner_members(
    private_source_max_bytes: u64,
    private_source_max_inodes: u64,
) -> Result<Vec<(&'static str, Vec<u8>, u32)>> {
    let profile = ryeos_external_execution_contract::canonical_json(&json!({
        "schema": 2,
        "account": lillux::GuestRuntimeAccount::Unix { uid: 65534, gid: 65534 },
        "private_source_max_bytes": private_source_max_bytes,
        "private_source_max_inodes": private_source_max_inodes,
        "owner_timeout_seconds": 600,
    }))?;
    Ok(vec![
        (OWNER_MEMBER, OWNER_MARKER.to_vec(), 0o755),
        ("guest-owner-profile.json", profile, 0o644),
    ])
}

pub fn stage_tree(root: &Path, members: &[(&str, &[u8], u32)]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    for (relative, bytes, mode) in members {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().context("member parent")?)?;
        std::fs::write(&path, bytes)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))?;
    }
    Ok(())
}

pub fn predicted_manifest_hash(root: &Path) -> Result<String> {
    let pinned = lillux::PinnedDirectory::open(root)?.context("tree root is absent")?;
    let manifest = ryeos_state::observe_external_content_tree_exact(&pinned)?;
    Ok(lillux::sha256_hex(
        lillux::canonical_json(&serde_json::to_value(&manifest)?)?.as_bytes(),
    ))
}

fn product() -> GuestProductStorage {
    GuestProductStorage {
        storage: "content",
        maximum_file_bytes: 1024 * 1024,
        maximum_total_bytes: 4 * 1024 * 1024,
    }
}

/// The trees and authored sources of one guest runtime flow, all staged
/// before the daemon starts.
pub struct GuestFlow {
    inputs: tempfile::TempDir,
    guest_stage: tempfile::TempDir,
    bundles: tempfile::TempDir,
    project: tempfile::TempDir,
    members: Vec<(&'static str, Vec<u8>, u32)>,
    verifier_hash: String,
    pub guest_hash: String,
    /// The recipe also names the product-slot tool as a consumer.
    slot_consumer: bool,
}

/// What the daemon answered for the qualification: the identities a signed
/// placement binding selects.
pub struct QualifiedGuest {
    pub guest_runtime_manifest_hash: String,
    pub attestation_hash: String,
    pub owner_principal: String,
    pub policy_ref: String,
    pub required_claims: Vec<String>,
    pub witness_hash: String,
    pub evidence:
        ryeos_state::external_content::products::qualification::ProductQualificationEvidence,
}

impl GuestFlow {
    pub fn prepare() -> Result<Self> {
        Self::prepare_with_private_source(32 * 1024 * 1024, 1024)
    }

    /// The guest owner's private source holds the package the snapshot is
    /// staged as; the ordinary fixture's debug-built executables need the
    /// production profile's ceiling, not the small default.
    pub fn prepare_with_private_source(
        private_source_max_bytes: u64,
        private_source_max_inodes: u64,
    ) -> Result<Self> {
        let inputs = tempfile::tempdir()?;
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
        let members = guest_owner_members(private_source_max_bytes, private_source_max_inodes)?;
        let guest_stage = tempfile::tempdir()?;
        let borrowed = borrow(&members);
        stage_tree(guest_stage.path(), &borrowed)?;
        let guest_hash = predicted_manifest_hash(guest_stage.path())?;
        ensure!(
            guest_hash != verifier_hash,
            "the trees must have distinct identities"
        );
        Ok(Self {
            inputs,
            guest_stage,
            bundles: tempfile::tempdir()?,
            project: tempfile::tempdir()?,
            members,
            verifier_hash,
            guest_hash,
            slot_consumer: false,
        })
    }

    /// The signed recipe also names the product-slot tool as a consumer of
    /// the guest product, so a daemon test can select it for that tool.
    pub fn with_slot_consumer(mut self) -> Self {
        self.slot_consumer = true;
        self
    }

    /// The manifest hash of the staged verifier tree: a small exact tree
    /// a daemon test can import and bind as a consumer's own content.
    pub fn verifier_manifest_hash(&self) -> &str {
        &self.verifier_hash
    }

    /// Hand the staged trees to the node account, which reads them in the
    /// real-isolation mode.
    pub fn hand_over_staged(&self) -> Result<()> {
        ryeosd::test_support::process_scopes::hand_over(self.inputs.path())?;
        ryeosd::test_support::process_scopes::hand_over(self.guest_stage.path())
    }

    /// Inside the pre-init callback, after the workflow bundles: author the
    /// verifier bundle and guest sources, register them and admit the
    /// import root.
    pub fn author_before_start(&self, state: &Path, fixture: &FastFixture) -> Result<()> {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .context("repository root")?;
        let identity = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
            fixture.publisher.clone(),
        )?;
        let (bundle, _) = candidate_authoring::write_candidate_authoring_bundle(
            repository,
            self.bundles.path(),
            &identity,
            &self.verifier_hash,
            &self.verifier_hash,
            false,
            false,
            None,
            None,
            None,
        );
        ryeosd::test_support::process_scopes::hand_over(self.bundles.path())?;
        runtime_qualification::write_guest_runtime_sources(
            &bundle.root,
            &identity,
            &self.guest_hash,
            &self.verifier_hash,
            &GUEST_RUNTIME_REQUIRED_CLAIMS,
            &product(),
            &runtime_qualification::ordinary_launch_shape(),
            self.slot_consumer,
        );
        ryeosd::test_support::fast_fixture::register_presigned_fixture_bundle(
            state,
            "external-candidate-authoring",
            &bundle.root,
            fixture,
        )?;
        public_qualification::admit_import_root(
            state,
            fixture,
            "guest-inputs",
            self.inputs.path(),
            &[],
        )
    }

    /// On the running node: import and bind the verifier tree, capture the
    /// guest tree through its producer, import and bind it, launch the
    /// verifier and publish the qualification.
    pub async fn qualify(
        &self,
        harness: &DaemonHarness,
        fixture: &FastFixture,
    ) -> Result<QualifiedGuest> {
        let imported = public_qualification::import_tree(
            harness,
            "guest-inputs",
            "verifier",
            "content",
            64 * 1024 * 1024,
        )
        .await?;
        ensure!(
            imported["manifest_hash"] == self.verifier_hash.as_str(),
            "the daemon imported a different verifier tree"
        );
        public_qualification::bind_tree(
            harness,
            &imported,
            GUEST_RUNTIME_VERIFIER_REF,
            &fixture.publisher_fp(),
        )
        .await?;

        let borrowed = borrow(&self.members);
        let recipe = if self.slot_consumer {
            runtime_qualification::guest_runtime_recipe_source_with_slot_consumer(
                &self.guest_hash,
                &GUEST_RUNTIME_REQUIRED_CLAIMS,
                &product(),
            )
        } else {
            runtime_qualification::guest_runtime_recipe_source(
                &self.guest_hash,
                &GUEST_RUNTIME_REQUIRED_CLAIMS,
                &product(),
            )
        };
        guest_runtime_producer::write_guest_runtime_producer(
            self.project.path(),
            &fixture.publisher,
            &recipe,
            &borrowed,
        )?;
        ryeosd::test_support::process_scopes::hand_over(self.project.path())?;
        let producer = execute_producer(harness, self.project.path()).await?;
        let captured = public_qualification::production_service(
            harness,
            "service:external-content/capture-product",
            json!({
                "chain_root_id": producer, "thread_id": producer,
                "recipe_binding": guest_runtime_producer::RECIPE_BINDING,
                "product_name": guest_runtime_producer::PRODUCT_NAME,
            }),
        )
        .await?;
        assert_captured_owner_is_the_staged_marker(harness, &captured, &self.guest_hash)?;
        refuse_a_digest_no_record_holds(harness).await?;

        let subject = public_qualification::production_service(
            harness,
            "service:external-content/import-retained-product",
            json!({
                "witness_hash":captured["witness_hash"],
                "witness_source":{"kind":"local_capture"},
                "maximum_bytes":4 * 1024 * 1024,
            }),
        )
        .await?;
        public_qualification::bind_tree(
            harness,
            &subject,
            GUEST_RUNTIME_VERIFIER_REF,
            &fixture.publisher_fp(),
        )
        .await?;
        let launched = match public_qualification::launch_verifier(
            harness,
            &captured["witness_hash"],
            GUEST_RUNTIME_RELATIONSHIP,
        )
        .await
        {
            Ok(launched) => launched,
            Err(error) => {
                print_failure(harness).await;
                return Err(error);
            }
        };
        let (attestation_hash, evidence) = public_qualification::publish_qualification(
            harness,
            &captured["witness_hash"],
            GUEST_RUNTIME_RELATIONSHIP,
            &launched,
        )
        .await?;
        let witness_hash = captured["witness_hash"]
            .as_str()
            .context("witness hash")?
            .to_owned();
        ensure!(
            evidence.product_witness_hash == witness_hash,
            "the qualification names a different product witness than the capture"
        );
        // The qualification's owner is the operator whose grant the node
        // rechecks when a run starts (the key that asked for it), not the
        // node key that signed the attestation.
        let owner_principal = format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&fixture.user.public_key())
        );
        let mut required_claims: Vec<String> = GUEST_RUNTIME_REQUIRED_CLAIMS
            .iter()
            .map(|claim| (*claim).to_owned())
            .collect();
        required_claims.sort();
        Ok(QualifiedGuest {
            guest_runtime_manifest_hash: self.guest_hash.clone(),
            attestation_hash,
            owner_principal,
            policy_ref: runtime_qualification::GUEST_RUNTIME_POLICY_REF.to_owned(),
            required_claims,
            witness_hash,
            evidence,
        })
    }
}

impl GuestFlow {
    /// Qualify the already captured guest product again, under the
    /// relationship that names the product-slot tool as consumer, through
    /// the same verifier launch and publication services. Returns the
    /// attestation hash and its evidence.
    pub async fn qualify_for_slot_tool(
        &self,
        harness: &DaemonHarness,
        qualified: &QualifiedGuest,
        relationship: &str,
    ) -> Result<(
        String,
        ryeos_state::external_content::products::qualification::ProductQualificationEvidence,
    )> {
        ensure!(
            self.slot_consumer,
            "the recipe names no product-slot consumer: build the flow with_slot_consumer"
        );
        let witness = serde_json::Value::String(qualified.witness_hash.clone());
        let launched =
            public_qualification::launch_verifier(harness, &witness, relationship).await?;
        public_qualification::publish_qualification(harness, &witness, relationship, &launched)
            .await
    }
}

fn borrow<'a>(members: &'a [(&'static str, Vec<u8>, u32)]) -> Vec<(&'static str, &'a [u8], u32)> {
    members
        .iter()
        .map(|(path, bytes, mode)| (*path, bytes.as_slice(), *mode))
        .collect()
}

async fn execute_producer(harness: &DaemonHarness, project: &Path) -> Result<String> {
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
        ryeosd::test_support::stderr_digest(&harness.stderr_so_far(), 400)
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
