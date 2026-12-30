//! A `node.bundle-set.update` on a real node, end to end, on a set the test
//! signed itself: the stage, the prepare and the signed receipt run in this
//! process as the node's own code runs them, the run stops where a kill after
//! the receipt would, and the real, unmodified daemon then starts and runs
//! recovery, the effect and boot in their true order.
//!
//! No real start runs the prepare: it needs the node's pinned catalog, a
//! publisher the node trusts and the release pipeline's evidence, none of
//! which a test node has, and the prepare is a step the person's request
//! already waits for before it is queued for a start. What the start does run
//! is everything after the receipt, and the receipt, the signed prepared
//! record and the staged sources it reads are the ones a real prepare writes.
//! The release evidence is the only thing replaced, by a proof that accepts it
//! and says so by its name.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::FastFixture;
use ryeos_app::bundle_publication::ReleasePolicyBinding;
use ryeos_app::bundle_publication::consumer::ResolvedSetCoordinate;
use ryeos_app::bundle_publication::test_publication::{
    BundleTarget, PublishedSet, SetSpec, TestPublisher, publish_set,
};

use ryeos_node::bundle_set_update::BundleSetUpdateSelection;
use ryeos_node::offline_operation::apply::apply_pending_offline_operations;
use ryeos_node::offline_operation::bundle_set_update_op::BundleSetUpdateArguments;
use ryeos_node::offline_operation::host::{BundleSetUpdatePrepare, ImageSeed, OfflineHost};
use ryeos_node::offline_operation::sign::{Delivery, SignDraft, sign_request_now};

const OPERATION: &str = "node.bundle-set.update";
const NAMESPACE: &str = "official";
const SET_NAME: &str = "development";

fn publisher() -> TestPublisher {
    TestPublisher::from_seed(0x71)
}

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: NAMESPACE.to_owned(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

/// Stands for the daemon's startup, with the update's prepare judged by the
/// test publisher.
struct TestHost;

impl OfflineHost for TestHost {
    fn image_seed(&self) -> Option<ImageSeed> {
        None
    }

    fn applies_daemon_start_only(&self) -> bool {
        true
    }

    fn scheduler_history_participant(
        &self,
        _app_root: &Path,
    ) -> anyhow::Result<
        Option<Box<dyn ryeos_app::execution_history_reset::SchedulerHistoryResetParticipant>>,
    > {
        Ok(None)
    }

    fn prepare_bundle_set_update(
        &self,
        request: BundleSetUpdatePrepare<'_>,
    ) -> anyhow::Result<ryeos_app::bundle_set_transaction::StoppedBundleSetApplyRequest> {
        ryeos_api::remote::test_publication::prepare_under_test_publisher(
            request,
            &publisher(),
            binding(),
        )
    }
}

/// A bundle whose signed manifest the node loads, at `version`.
fn extra_tree(root: &Path, fixture: &FastFixture, version: &str) -> std::path::PathBuf {
    let dir = root.join(format!("extra-{version}"));
    std::fs::create_dir_all(dir.join(".ryeos")).expect("tree dir");
    let manifest = format!(
        "name: extra\nversion: {version}\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
    );
    std::fs::write(
        dir.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            &manifest,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )
    .expect("write the signed manifest");
    dir
}

fn publish(app_root: &Path, extra: &Path, sequence: u64, previous: Option<String>) -> PublishedSet {
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(app_root).expect("the CAS");
    let substrate = ryeos_node::load_verified_substrate_identity(app_root).expect("substrate");
    let core = app_root.join(ryeos_engine::AI_DIR).join("bundles/core");
    // Every set carries the release's shipped profiles as the data-only
    // `node-profiles` member, and the node installed it beside core.
    let profiles = app_root
        .join(ryeos_engine::AI_DIR)
        .join("bundles/node-profiles");
    publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher(),
            binding: binding(),
            set_name: SET_NAME,
            target: BundleTarget::Portable,
            substrate_protocol: substrate.protocol,
            substrate_image_digest: &substrate.image_digest,
            sequence,
            previous_publication_attestation_hash: previous,
            bundles: vec![
                ("core", core.as_path()),
                ("extra", extra),
                ("node-profiles", profiles.as_path()),
            ],
        },
    )
    .expect("sign the set")
}

fn arguments(coordinate: &ResolvedSetCoordinate, expected: &str) -> BundleSetUpdateArguments {
    BundleSetUpdateArguments {
        catalog_remote: "release".to_owned(),
        catalog_namespace: NAMESPACE.to_owned(),
        selection: BundleSetUpdateSelection::Exact {
            catalog_publication_attestation_hash: coordinate
                .catalog_publication_attestation_hash
                .clone(),
            catalog_publication_hash: coordinate.catalog_publication_hash.clone(),
            catalog_snapshot_hash: coordinate.catalog_snapshot_hash.clone(),
            set_attestation_hash: coordinate.set_attestation_hash.clone(),
            set_hash: coordinate.set_hash.clone(),
        },
        allow_catalog_rollback: false,
        expected_bundle_set: expected.to_owned(),
    }
}

/// Sign the update against the stopped node's present facts and queue it as
/// the node's own operator does with the node stopped. Returns the request
/// digest. The set is staged separately, in this process.
fn queue_update(
    app_root: &Path,
    key: &lillux::crypto::Ed25519SigningKey,
    arguments: &BundleSetUpdateArguments,
) -> String {
    let signer = ryeos_engine::trust::compute_fingerprint(&key.public_key());
    let report =
        ryeos_node::offline_operation::deliver::local_facts_report(app_root, Some(&signer))
            .expect("the node's facts");
    let facts = report["facts"].as_object().expect("facts object");
    let spec = ryeos_node::offline_operation::table::lookup(OPERATION).expect("operation");
    let pins = ryeos_node::offline_operation::facts::MANDATORY_FACTS
        .iter()
        .chain(spec.preconditions)
        .map(|fact| {
            (
                (*fact).to_owned(),
                facts[*fact].as_str().expect("fact value").to_owned(),
            )
        })
        .collect();
    let delivery: Delivery = sign_request_now(
        SignDraft {
            node_fingerprint: report["node_fingerprint"]
                .as_str()
                .expect("node fingerprint")
                .to_owned(),
            operation: OPERATION.to_owned(),
            arguments: serde_json::to_value(arguments).expect("arguments"),
            inputs: Default::default(),
            expected_result: Default::default(),
            pins,
            limits: ryeos_node::offline_operation::limits::from_report(&report)
                .expect("the node records offline limits"),
            lifetime_minutes: None,
            grant: ryeos_node::offline_operation::sign::signer_authority(&report, &signer)
                .expect("the signing key holds a grant on the node"),
        },
        key,
    )
    .expect("sign the request");
    ryeos_node::offline_operation::deliver::accept_local(
        app_root,
        &delivery.request,
        &Default::default(),
    )
    .expect("queue the request");
    delivery.request.digest().expect("request digest")
}

fn node_identity(app_root: &Path) -> ryeos_node_runtime::identity::NodeIdentity {
    ryeos_node_runtime::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path(),
    )
    .expect("node identity")
}

fn stage(
    app_root: &Path,
    digest: &str,
    arguments: &BundleSetUpdateArguments,
    c: &ResolvedSetCoordinate,
) {
    ryeos_api::remote::test_publication::stage_under_test_publisher(
        app_root,
        digest,
        arguments,
        &node_identity(app_root),
        &publisher(),
        binding(),
        c.clone(),
    )
    .expect("stage the set");
}

/// The operator's grant has the genesis entry a real first run logs for it.
fn assert_genesis_entry(b: &DaemonHarness) {
    let key = b.user_key.clone().expect("operator key");
    let fingerprint = ryeos_engine::trust::compute_fingerprint(&key.public_key());
    let grant = std::fs::read(
        b.state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/auth/authorized_keys")
            .join(format!("{fingerprint}.toml")),
    )
    .expect("the operator's grant file");
    let digest = lillux::cas::sha256_hex(&grant);
    let node = node_identity(&b.state_path).signing_key().public_key();
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(&b.state_path, &node)
        .expect("the authority log");
    assert!(
        log.entries().iter().any(|entry| {
            entry.envelope.kind == ryeos_node_runtime::act_applier::GENESIS_GRANT_KIND
                && entry.body.as_ref().and_then(|body| body.after.as_deref())
                    == Some(digest.as_str())
        }),
        "the log holds the operator's genesis grant before the update"
    );
}

/// A request that signs the wrong set is refused, typed, before any receipt.
/// The node is stopped.
fn assert_wrong_set_refused(b: &DaemonHarness, published: &PublishedSet) {
    let probe = arguments(&published.coordinate, &"0".repeat(64));
    let key = b.user_key.clone().expect("operator key");
    let digest = queue_update(&b.state_path, &key, &probe);
    stage(&b.state_path, &digest, &probe, &published.coordinate);
    let report = apply_pending_offline_operations(&b.state_path, &TestHost).expect("apply");
    assert_eq!(report.refused.len(), 1, "{:?}", report.log_lines());
    let details = ryeos_node::offline_operation::test_stop::refusal_details(&b.state_path)
        .expect("refusals")
        .join(" | ");
    assert!(
        details.contains("bundle_set_update_set_mismatch"),
        "{details}"
    );
}

/// The set a person signs: the installed names plus the added bundle and its
/// tree, as `ryeos` computes it with the node stopped. It carries no
/// registration, so it is the same whenever the node prepares.
fn signed_set(b: &DaemonHarness, tree: &Path, scratch: &Path) -> String {
    let installed =
        ryeos_node::offline_operation::bundle_apply::installed_bundle_names(&b.state_path)
            .expect("installed names");
    // The tree as the node installs it: captured, then laid down again.
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(&b.state_path).expect("CAS");
    let laid_down_digest = |source: &Path, name: &str| {
        let captured = ryeos_app::bundle_publication::tree::capture_bundle_tree(
            source,
            &cas,
            &ryeos_state::LaunchCaptureBudget::at_format_ceilings(),
        )
        .expect("capture the tree");
        let laid = scratch.join(format!("laid-down-{name}"));
        let _ = std::fs::remove_dir_all(&laid);
        ryeos_app::bundle_publication::tree::materialize_bundle_tree(
            captured.manifest(),
            &cas,
            &laid,
        )
        .expect("lay the tree down");
        ryeos_app::bundle_transaction::tree_digest(&laid).expect("tree digest")
    };
    let extra_digest = laid_down_digest(tree, "extra");
    // The first update of a node with no active selection replaces every
    // installed bundle but Core, so the data-only `node-profiles` member
    // installed beside Core is staged too; a later one finds it current.
    let mut stages = vec![("extra", extra_digest.as_str())];
    let profiles_digest = laid_down_digest(
        &b.state_path
            .join(ryeos_engine::AI_DIR)
            .join("bundles/node-profiles"),
        "node-profiles",
    );
    if !installed.contains("extra") {
        stages.push(("node-profiles", profiles_digest.as_str()));
    }
    ryeos_node::offline_operation::bundle_apply::bundle_set_after_plan(&installed, &stages)
        .expect("the signed set")
}

/// Run one update through the stage, the prepare and the receipt in this
/// process, stopped before the effect; then let the real daemon finish it.
/// The node is stopped on entry and running on return.
async fn update(
    b: &mut DaemonHarness,
    published: &PublishedSet,
    tree: &Path,
    scratch: &Path,
) -> String {
    assert_wrong_set_refused(b, published);
    // A later second: the node's registration is signed afresh, and the set
    // the person signed still holds.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let built = signed_set(b, tree, scratch);
    let args = arguments(&published.coordinate, &built);
    let key = b.user_key.clone().expect("operator key");
    let digest = queue_update(&b.state_path, &key, &args);
    stage(&b.state_path, &digest, &args, &published.coordinate);
    ryeos_node::offline_operation::test_stop::stop_before_next_effect();
    let report = apply_pending_offline_operations(&b.state_path, &TestHost).expect("apply");
    assert!(
        report.applied.is_empty(),
        "the run stopped before the effect: {:?}",
        report.log_lines()
    );
    let node = node_identity(&b.state_path);
    let receipts =
        ryeos_node::offline_operation::read_receipts(&b.state_path, &node).expect("ledger");
    assert!(
        receipts
            .receipts
            .iter()
            .any(|receipt| receipt.body.request_digest == digest),
        "the receipt is in the ledger: {:?} {:?}",
        report.log_lines(),
        ryeos_node::offline_operation::test_stop::refusal_details(&b.state_path)
    );
    // The real daemon's start runs recovery, the effect and boot.
    b.respawn_with(|_| {})
        .await
        .expect("the node boots with the update applied");
    digest
}

fn assert_applied(b: &DaemonHarness, version: &str) {
    let app_root = &b.state_path;
    let registration = app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/bundles/extra.yaml");
    assert!(registration.is_file(), "the update's bundle is registered");
    let manifest = std::fs::read_to_string(
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles/extra/.ryeos/manifest.yaml"),
    )
    .expect("the installed manifest");
    assert!(
        manifest.contains(&format!("version: {version}")),
        "{manifest}"
    );
    ryeos_node::init::verify_init_completion(app_root)
        .expect("the completion verifies")
        .expect("a completion exists");
}

/// The active-selection record is read only as the completion pins it: the
/// honest file loads, a file naming another selection or with its catalog
/// high-water lowered is refused `active_selection_unpinned`. The node is
/// stopped.
fn assert_selection_pinned(b: &DaemonHarness) {
    let app_root = &b.state_path;
    let cas = ryeos_node::bundle_set_update::open_stopped_bundle_cas(app_root).expect("CAS");
    let load = || ryeos_node::bundle_set_update::load_active_published_set(app_root, &cas);
    let path = ryeos_app::bundle_set_transaction::active_selection_path(app_root);
    let honest = std::fs::read(&path).expect("the active-selection record");
    assert!(load().expect("the honest record loads").is_some());
    let refused = |bytes: Vec<u8>, what: &str| {
        std::fs::write(&path, bytes).expect("replace the record");
        let error = load().err().unwrap_or_else(|| panic!("{what} loaded"));
        assert!(
            format!("{error:#}").contains(ryeos_node::bundle_set_update::ACTIVE_SELECTION_UNPINNED),
            "{what}: {error:#}"
        );
    };
    let mut other: serde_json::Value = serde_json::from_slice(&honest).expect("record json");
    other["selection_hash"] = serde_json::json!("a".repeat(64));
    refused(
        serde_json::to_vec_pretty(&other).unwrap(),
        "a swapped selection",
    );
    let mut lowered: serde_json::Value = serde_json::from_slice(&honest).expect("record json");
    lowered["catalog_high_water"] = serde_json::json!({});
    refused(
        serde_json::to_vec_pretty(&lowered).unwrap(),
        "a lowered high-water",
    );
    std::fs::write(&path, honest).expect("restore the record");
    assert!(load().expect("the restored record loads").is_some());
}

/// The node's two surfaces for the applied set, `ryeos node doctor`'s
/// `active_bundle_set` row and the signed capability report, must name the
/// selection the node's own active-selection record holds, or `none` before
/// any update. Returns the hash, if any.
fn assert_surfaces_name_the_set(b: &DaemonHarness) -> Option<String> {
    let app_root = &b.state_path;
    let record = ryeos_app::bundle_set_transaction::active_selection_path(app_root);
    let held: Option<String> = std::fs::read(&record).ok().map(|bytes| {
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("the record is JSON")
            ["selection_hash"]
            .as_str()
            .expect("a selection hash")
            .to_owned()
    });
    let signed = ryeos_node::capability_report::SignedNodeCapabilityReport::read_verified(app_root)
        .expect("read the signed report")
        .expect("the node wrote a report at its start");
    assert_eq!(
        signed
            .report
            .active_bundle_set
            .as_ref()
            .map(|set| set.selection_hash.clone()),
        held,
        "the capability report names the set the node holds"
    );
    let doctor = std::process::Command::new(common::ryeos_binary())
        .args(["node", "doctor", "--app-root"])
        .arg(app_root)
        .arg("--json")
        .env("RYEOS_APP_ROOT", app_root)
        .env("HOME", b.user_space.path())
        .env("NO_COLOR", "1")
        .env_remove("RYEOS_CLIENT_KEY")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run doctor");
    let rows: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor printed no JSON ({error}): {}",
            String::from_utf8_lossy(&doctor.stderr)
        )
    });
    let row = rows["checks"]
        .as_array()
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check["name"] == "active_bundle_set")
        })
        .unwrap_or_else(|| panic!("no active_bundle_set row: {rows}"));
    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(
        row["detail"]["selection_hash"],
        serde_json::json!(held),
        "doctor names the set the node holds: {row}"
    );
    held
}

#[tokio::test(flavor = "multi_thread")]
async fn an_update_receipted_in_process_is_finished_by_the_real_daemons_start_and_boots_twice_more()
{
    let (mut b, fixture) = DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        common::fast_fixture::log_genesis_for_operator(state_path)
    })
    .await
    .expect("start the node");
    let scratch = tempfile::tempdir().expect("scratch");
    b.stop_gracefully().await.expect("stop to publish");
    let tree_one = extra_tree(scratch.path(), &fixture, "1.0.0");
    let one = publish(&b.state_path, &tree_one, 0, None);
    assert_genesis_entry(&b);
    assert_eq!(
        assert_surfaces_name_the_set(&b),
        None,
        "before any update no set is named"
    );
    let first = update(&mut b, &one, &tree_one, scratch.path()).await;
    assert_applied(&b, "1.0.0");
    let first_set = assert_surfaces_name_the_set(&b).expect("the update's set is named");
    for _ in 0..2 {
        b.stop_gracefully().await.expect("stop");
        b.respawn_with(|_| {})
            .await
            .expect("start with nothing pending");
        assert_applied(&b, "1.0.0");
        let key = node_identity(&b.state_path).signing_key().public_key();
        assert!(
            ryeos_node::bundle_set_update_prepared::read(&b.state_path, &first, &key)
                .expect("read the prepared record")
                .is_none(),
            "no prepared record is left"
        );
    }
    // A second update on top of the selection the node signed.
    b.stop_gracefully().await.expect("stop to publish");
    let tree_two = extra_tree(scratch.path(), &fixture, "1.1.0");
    let two = publish(
        &b.state_path,
        &tree_two,
        1,
        Some(one.coordinate.catalog_publication_attestation_hash.clone()),
    );
    update(&mut b, &two, &tree_two, scratch.path()).await;
    assert_applied(&b, "1.1.0");
    assert_ne!(
        assert_surfaces_name_the_set(&b).expect("the second set is named"),
        first_set,
        "the second update moved the named set"
    );
    b.stop_gracefully().await.expect("stop to read the record");
    assert_selection_pinned(&b);
}
