//! End to end: an operator publishes an installed bundle and a stranger reads
//! it over the `/published` routes.
//!
//! A real daemon runs with the workflow bundles installed. The operator signs a
//! publication record with their own key (the steps `ryeos publish` takes after
//! it has frozen the bundle) and submits it. The routes are then read with no
//! credential at all: describe, list and every blob verify against the node
//! countersignature and the frozen manifest, a hash outside the closure is
//! refused identically whatever it is, and a retired or expired publication
//! answers with its own code. The capability report follows each change.

use std::collections::BTreeSet;

use ryeosd::test_support as common;

use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_config_fixture_bundle, register_workflow_bundles,
    set_fixture_bundle_modes,
};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::bundle_publication::release_records::{
    CasOutput, GENESIS_EXISTS_CODE, RELEASE_STEP_UNROOTED_CODE, ReleaseCatalog, ReleaseRecordStore,
    ReleaseRunOutcome,
};
use ryeos_engine::bundle_requirement::BundleRequirement;
use ryeos_engine::trust::{
    PublicationManifest, PublicationRecord, ServedIndex, ServedPublication, compute_fingerprint,
};
use ryeos_node::capability_report::{CAPABILITY_REPORT_SCHEMA, SignedNodeCapabilityReport};
use serde_json::{Value, json};

const BUNDLE: &str = "knowledge";

pub(crate) async fn service(h: &DaemonHarness, service: &str, params: Value) -> (u16, Value) {
    let (status, body) = h
        .post_execute(service, ".", params)
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

pub(crate) async fn get(h: &DaemonHarness, path: &str) -> (u16, Vec<u8>) {
    let (status, _, body) = h
        .raw_request(reqwest::Method::GET, path)
        .await
        .expect("GET");
    (status.as_u16(), body)
}

async fn get_json(h: &DaemonHarness, path: &str) -> (u16, Value) {
    let (status, body) = get(h, path).await;
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|error| panic!("{path} answered non-JSON ({error}): {body:?}"));
    (status, value)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) struct Frozen {
    bundle: String,
    pub(crate) manifest_hash: String,
    node_fingerprint: String,
    version: String,
    read_bound: u64,
}

pub(crate) async fn freeze(h: &DaemonHarness) -> Frozen {
    freeze_named(h, BUNDLE).await
}

async fn freeze_named(h: &DaemonHarness, bundle: &str) -> Frozen {
    let (status, frozen) = service(
        h,
        "service:publication/freeze",
        json!({ "bundle_name": bundle }),
    )
    .await;
    assert_eq!(status, 200, "{frozen:#}");
    let result = &frozen["result"];
    Frozen {
        bundle: bundle.to_owned(),
        manifest_hash: result["manifest_hash"].as_str().expect("hash").to_owned(),
        node_fingerprint: result["node_fingerprint"].as_str().expect("fp").to_owned(),
        version: result["bundle_version"]
            .as_str()
            .expect("version")
            .to_owned(),
        read_bound: result["largest_file_bytes"]
            .as_u64()
            .unwrap()
            .max(result["manifest_bytes"].as_u64().unwrap())
            .max(ryeos_engine::trust::MIN_PUBLICATION_READ_BYTES),
    }
}

fn now_plus(secs: i64) -> u64 {
    lillux::time::unix_secs_now().saturating_add_signed(secs)
}

pub(crate) fn record(frozen: &Frozen, id_seed: u8, not_after_in_secs: u64) -> PublicationRecord {
    record_at(frozen, id_seed, now_plus(not_after_in_secs as i64))
}

fn record_at(frozen: &Frozen, id_seed: u8, not_after: u64) -> PublicationRecord {
    let now = lillux::time::unix_secs_now();
    PublicationRecord::new(
        &hex(&[id_seed; 16]),
        &hex(&rand::random::<[u8; 16]>()),
        &frozen.node_fingerprint,
        &frozen.manifest_hash,
        &frozen.bundle,
        &frozen.version,
        &lillux::time::iso8601_from_unix_secs(not_after),
        &lillux::time::iso8601_from_unix_secs(now),
        frozen.read_bound,
    )
}

pub(crate) async fn publish(
    h: &DaemonHarness,
    record: &PublicationRecord,
    key: &Ed25519SigningKey,
) -> (u16, Value) {
    let signature = record.sign_as_owner(key).expect("sign");
    service(
        h,
        "service:publication/publish",
        json!({
            "record": record,
            "signature": signature,
            "signer": format!("fp:{}", compute_fingerprint(&key.public_key())),
        }),
    )
    .await
}

async fn start() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| register_workflow_bundles(state_path, fixture),
        |_| {},
    )
    .await
    .expect("start daemon with the workflow bundles")
}

fn report(h: &DaemonHarness) -> Value {
    let signed = SignedNodeCapabilityReport::read_verified(&h.state_path)
        .expect("the report verifies")
        .expect("a report is recorded");
    assert_eq!(signed.report.schema, CAPABILITY_REPORT_SCHEMA);
    serde_json::to_value(&signed.report.publications).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_reads_a_published_bundle_and_only_that_bundle() {
    let (h, fixture) = start().await;
    let operator_fp = compute_fingerprint(&fixture.user.public_key());

    // Nothing is published yet, and the report says so.
    let (status, listed) = get_json(&h, "/published").await;
    assert_eq!(status, 200, "{listed:#}");
    assert_eq!(listed["publications"], json!([]));
    assert_eq!(report(&h)["live"], json!([]));

    let frozen = freeze(&h).await;
    let record = record(&frozen, 0x11, 3600);
    let id = record.id.clone();

    // Only a key of the identity that owns the bundle publishes: another
    // identity's key is refused before its signature is read.
    let (status, refused) = publish(&h, &record, &fixture.authoring).await;
    assert_eq!(status, 403, "{refused:#}");
    assert!(
        refused.to_string().contains("publication_signer_not_owner"),
        "{refused:#}"
    );
    // A past not_after and one beyond the node's maximum are refused.
    let (status, refused) =
        publish(&h, &record_at(&frozen, 0x12, now_plus(-10)), &fixture.user).await;
    assert_eq!(status, 400, "{refused:#}");
    let (status, refused) = publish(
        &h,
        &record_at(&frozen, 0x13, now_plus(91 * 86_400)),
        &fixture.user,
    )
    .await;
    assert_eq!(status, 400, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("publication_not_after_too_far"),
        "{refused:#}"
    );
    // A record naming a manifest this node never froze is refused.
    let mut unfrozen = record.clone();
    unfrozen.root = ryeos_engine::trust::PublicationRoot::BundleExport {
        manifest_hash: "d".repeat(64),
    };
    let (status, _) = publish(&h, &unfrozen, &fixture.user).await;
    assert_ne!(status, 200);

    let (status, published) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    let record_hash = published["result"]["record_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(record_hash, record.body_hash().unwrap());
    assert_eq!(
        published["result"]["report"]["refreshed"], true,
        "{published:#}"
    );

    // The list names it, without any operator identity.
    let (status, listed) = get_json(&h, "/published").await;
    assert_eq!(status, 200, "{listed:#}");
    assert_eq!(listed["publications"][0]["id"], json!(id));
    assert!(!listed.to_string().contains(&operator_fp));

    // Describe: the body, its hash and the node countersignature verify under
    // the node key, and the operator's signature and fingerprint are absent.
    let (status, body) = get(&h, &format!("/published/{id}")).await;
    assert_eq!(status, 200);
    let text = String::from_utf8(body.clone()).unwrap();
    assert!(!text.contains(&operator_fp), "{text}");
    let described: Value = serde_json::from_slice(&body).unwrap();
    let manifest: PublicationManifest =
        serde_json::from_value(described["manifest"].clone()).expect("the manifest object");
    let mut served = described.clone();
    served.as_object_mut().unwrap().remove("manifest");
    let served: ServedPublication = serde_json::from_value(served).expect("served form");
    served
        .verify(&fixture.node.public_key())
        .expect("the node countersignature verifies under the node key");
    assert_eq!(served.record_hash, record_hash);
    assert!(
        served.verify(&fixture.user.public_key()).is_err(),
        "only the node key verifies the countersignature"
    );

    // Every blob of the closure is served and hashes to its name.
    let (status, manifest_blob) = get(
        &h,
        &format!("/published/{id}/blob/{}", frozen.manifest_hash),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(lillux::sha256_hex(&manifest_blob), frozen.manifest_hash);
    let mut seen = BTreeSet::new();
    for entry in &manifest.entries {
        if !seen.insert(entry.hash.clone()) {
            continue;
        }
        let (status, bytes) = get(&h, &format!("/published/{id}/blob/{}", entry.hash)).await;
        assert_eq!(status, 200, "{}", entry.path);
        assert_eq!(lillux::sha256_hex(&bytes), entry.hash, "{}", entry.path);
        assert_eq!(bytes.len() as u64, entry.size);
    }

    // A hash outside the closure is refused with one answer, whatever it is,
    // including the record's own body hash and hashes the store may hold.
    let outside: Vec<String> = vec![
        "e".repeat(64),
        lillux::sha256_hex(b"not in the closure"),
        record_hash.clone(),
        frozen.node_fingerprint.clone(),
        "not-a-hash".to_owned(),
        "A".repeat(64),
    ];
    let mut answers = BTreeSet::new();
    for hash in &outside {
        let (status, body) = get(&h, &format!("/published/{id}/blob/{hash}")).await;
        assert_eq!(status, 404, "{hash}");
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["code"], "object_not_in_scope", "{hash}");
        answers.insert(body);
    }
    assert_eq!(answers.len(), 1, "out-of-scope answers differ: {answers:?}");

    // Unknown ids, other methods and other paths.
    let (status, value) = get_json(&h, &format!("/published/{}", "f".repeat(32))).await;
    assert_eq!(
        (status, &value["error"]["code"]),
        (404, &json!("publication_not_found"))
    );
    let (status, _, _) = h
        .raw_request(reqwest::Method::POST, &format!("/published/{id}"))
        .await
        .unwrap();
    assert_eq!(status.as_u16(), 405);
    let (status, _) = get(&h, &format!("/published/{id}/blob")).await;
    assert_eq!(status, 404);

    // The report lists it live.
    let live = report(&h)["live"].clone();
    assert_eq!(live[0]["id"], json!(id), "{live:#}");
    assert_eq!(live[0]["manifest_hash"], json!(frozen.manifest_hash));
    let facts = report(&h);
    assert_eq!(facts["per_address_limits"], true);
    let limits = &facts["address_limits"];
    for field in [
        "keyless_in_flight_max",
        "per_address_capacity",
        "per_address_refill_millis",
        "per_address_tracked_max",
    ] {
        assert!(limits[field].as_u64().unwrap() > 0, "{field}: {limits:#}");
    }
    assert!(
        limits["keyless_routes"]
            .as_array()
            .unwrap()
            .contains(&json!("health/status")),
        "{limits:#}"
    );
    assert!(facts["daily_byte_cap"].as_u64().unwrap() > 0);
    assert!(
        facts["node_key_rotation_note"]
            .as_str()
            .unwrap()
            .contains("existing publication links stop verifying; re-share them")
    );

    // Retire: the id answers publication_retired with a category, the list
    // drops it, and the report lists it as retired.
    let (status, listed) = service(&h, "service:publication/list", json!({})).await;
    assert_eq!(status, 200, "{listed:#}");
    assert_eq!(listed["result"]["publications"][0]["status"], "live");
    let (status, retired) = service(&h, "service:publication/retire", json!({ "id": id })).await;
    assert_eq!(status, 200, "{retired:#}");
    assert_eq!(retired["result"]["newly_retired"], true);
    let (status, gone) = get_json(&h, &format!("/published/{id}")).await;
    assert_eq!(status, 410, "{gone:#}");
    assert_eq!(gone["error"]["code"], "publication_retired");
    assert_eq!(gone["error"]["reason"], "retired");
    assert!(gone["error"]["retired_at"].is_string());
    let (status, gone) = get_json(
        &h,
        &format!("/published/{id}/blob/{}", frozen.manifest_hash),
    )
    .await;
    assert_eq!(
        (status, &gone["error"]["code"]),
        (410, &json!("publication_retired"))
    );
    let (_, listed) = get_json(&h, "/published").await;
    assert_eq!(listed["publications"], json!([]));
    let facts = report(&h);
    assert_eq!(facts["live"], json!([]));
    assert_eq!(facts["retired"][0]["id"], json!(id));
    assert_eq!(facts["retired"][0]["reason"], "retired");
    // The same id cannot be published again.
    let (status, _) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 409);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publication_stops_being_served_after_not_after() {
    let (h, fixture) = start().await;
    let frozen = freeze(&h).await;
    // A window long enough that the publish and the first read land inside it
    // however loaded the runner is, then a wait that ends only once
    // `not_after` has passed by the clock the node reads.
    let not_after = now_plus(30);
    let record = record_at(&frozen, 0x21, not_after);
    let (status, published) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    let (status, _) = get(&h, &format!("/published/{}", record.id)).await;
    assert_eq!(status, 200);
    let waited_from = std::time::Instant::now();
    while lillux::time::unix_secs_now() <= not_after + 1 {
        assert!(
            waited_from.elapsed() < std::time::Duration::from_secs(60),
            "the clock did not pass not_after {not_after} within 60 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    let (status, gone) = get_json(&h, &format!("/published/{}", record.id)).await;
    assert_eq!(status, 410, "{gone:#}");
    assert_eq!(gone["error"]["code"], "publication_expired");
    let (_, listed) = get_json(&h, "/published").await;
    assert_eq!(listed["publications"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_version_is_the_frozen_manifests_and_a_mismatch_is_refused() {
    let (h, fixture) = start().await;
    let frozen = freeze(&h).await;
    let mut wrong = record(&frozen, 0x22, 3600);
    wrong.version = format!("{}-other", frozen.version);
    let (status, refused) = publish(&h, &wrong, &fixture.user).await;
    assert_eq!(status, 400, "{refused:#}");
    assert_eq!(refused["code"], "publication_malformed", "{refused:#}");
    let right = record(&frozen, 0x23, 3600);
    let (status, published) = publish(&h, &right, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    assert_eq!(published["result"]["version"], frozen.version.as_str());
    let (_, listed) = get_json(&h, "/published").await;
    assert_eq!(
        listed["publications"][0]["version"],
        frozen.version.as_str()
    );
    let (_, described) = get_json(&h, &format!("/published/{}", right.id)).await;
    assert_eq!(described["record"]["version"], frozen.version.as_str());
    assert_eq!(
        described["manifest"]["bundle_version"],
        frozen.version.as_str()
    );
}

async fn gc(h: &DaemonHarness) -> Value {
    let (status, body) = service(
        h,
        "service:maintenance/gc",
        json!({ "dry_run": false, "compact": false }),
    )
    .await;
    assert_eq!(status, 200, "{body:#}");
    body["result"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gc_pass_keeps_a_live_publication_and_reclaims_it_after_retire() {
    let (h, fixture) = start().await;
    let frozen = freeze(&h).await;
    let record = record(&frozen, 0x31, 3600);
    let id = record.id.clone();
    let (status, published) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");

    // The frozen blobs are referenced by nothing else: a sweep that does not
    // pin the publication would take them.
    let swept = gc(&h).await;
    let (status, body) = get(&h, &format!("/published/{id}")).await;
    assert_eq!(status, 200, "after GC {swept:#}");
    let described: Value = serde_json::from_slice(&body).unwrap();
    let manifest: PublicationManifest =
        serde_json::from_value(described["manifest"].clone()).unwrap();
    let (status, bytes) = get(
        &h,
        &format!("/published/{id}/blob/{}", frozen.manifest_hash),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(lillux::sha256_hex(&bytes), frozen.manifest_hash);
    for entry in &manifest.entries {
        let (status, bytes) = get(&h, &format!("/published/{id}/blob/{}", entry.hash)).await;
        assert_eq!(status, 200, "{} after GC {swept:#}", entry.path);
        assert_eq!(lillux::sha256_hex(&bytes), entry.hash);
    }

    // Retire, then put the record file back byte for byte: the tombstone
    // still wins.
    let record_file = ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .state()
        .join("publications")
        .join(format!("{id}.json"));
    let kept = std::fs::read(&record_file).expect("the stored record");
    let (status, retired) = service(&h, "service:publication/retire", json!({ "id": id })).await;
    assert_eq!(status, 200, "{retired:#}");
    std::fs::remove_file(&record_file).unwrap();
    std::fs::write(&record_file, &kept).unwrap();
    let (status, gone) = get_json(&h, &format!("/published/{id}")).await;
    assert_eq!(status, 410, "{gone:#}");
    assert_eq!(gone["error"]["code"], "publication_retired");

    // With the publication retired, a sweep may reclaim the closure.
    let swept = gc(&h).await;
    assert!(
        swept["deleted_objects"].as_u64().unwrap() >= 1,
        "the retired publication's manifest is no longer pinned: {swept:#}"
    );
}

/// A release step's outputs are held by its run record through GC: an
/// unfinished run keeps every coordinate its steps named, the run's end lets
/// GC collect them, and a record that cannot be parsed stops GC until it is
/// abandoned, with its bytes kept.
#[tokio::test(flavor = "multi_thread")]
async fn release_records_hold_step_outputs_through_gc_until_the_run_ends() {
    let (h, _fixture) = start().await;
    let frozen = freeze(&h).await;
    let cas = lillux::CasStore::new(h.state_path.join(".ryeos/state/objects"));
    assert!(cas.has_object(&frozen.manifest_hash).unwrap());
    let records = ReleaseRecordStore::for_app_root(&h.state_path);

    // A run whose pre-minted root thread does not exist yet (a launch in
    // flight), and one completed step of it naming the frozen manifest: GC
    // between two steps must neither close the run nor collect the output.
    let root_thread = "T-release-run-under-test";
    let run = records
        .begin_run("submit", root_thread, None)
        .expect("the run record");
    records
        .record_completed_step(
            "generation_finalize",
            Some(root_thread),
            vec![CasOutput::object(frozen.manifest_hash.clone())],
            &json!({}),
        )
        .expect("the step record");
    let swept = gc(&h).await;
    assert!(
        cas.has_object(&frozen.manifest_hash).unwrap(),
        "an unfinished run keeps its completed step's output: {swept:#}"
    );

    // The run ends: the next GC may collect what its steps named.
    records
        .close_run(&run, ReleaseRunOutcome::Completed(&json!({})))
        .unwrap();
    let swept = gc(&h).await;
    assert!(
        !cas.has_object(&frozen.manifest_hash).unwrap(),
        "a finished run's step outputs are no longer rooted: {swept:#}"
    );

    // A record GC cannot parse stops it, typed, naming the abandon.
    let broken = records
        .operations_dir()
        .join("00000000-0000-4000-8000-000000000001.json");
    std::fs::write(&broken, b"{not json").unwrap();
    let (status, refused) = service(
        &h,
        "service:maintenance/gc",
        json!({ "dry_run": false, "compact": false }),
    )
    .await;
    assert_eq!(
        status, 409,
        "an unparsable record must stop GC: {refused:#}"
    );
    assert!(
        refused
            .to_string()
            .contains("bundle_release_record_unreadable"),
        "the refusal carries its code: {refused:#}"
    );
    assert!(
        refused
            .to_string()
            .contains("node.bundle-release.abandon-record"),
        "the refusal names the abandon: {refused:#}"
    );

    // Abandoning it moves it aside, keeps its bytes, and GC runs again.
    let report = records
        .abandon(broken.to_str().unwrap())
        .expect("abandon an unparsable record");
    assert_eq!(report.record_kind, "unparsable");
    assert!(report.released_objects.is_empty() && report.released_blobs.is_empty());
    assert_eq!(std::fs::read(&report.kept_at).unwrap(), b"{not json");
    assert!(!broken.exists());
    gc(&h).await;
}

fn catalog(remote: &str, namespace: &str) -> ReleaseCatalog {
    ReleaseCatalog {
        catalog_remote: remote.to_owned(),
        catalog_namespace: namespace.to_owned(),
    }
}

fn is_typed_refusal(error: &anyhow::Error, code: &str) -> bool {
    error
        .downcast_ref::<ryeos_app::handler_error::HandlerError>()
        .is_some_and(|typed| format!("{typed:?}").contains(code))
}

/// A bootstrap run record names its pre-minted root thread before any step:
/// a release step recorded under that thread is rooted, its outputs survive a
/// GC pass until the run ends, and the record reads as a `bootstrap`
/// operation carrying the request digest and the catalog it was launched for.
#[tokio::test(flavor = "multi_thread")]
async fn a_bootstrap_run_record_roots_its_chain_and_reads_as_bootstrap() {
    let (h, _fixture) = start().await;
    let frozen = freeze(&h).await;
    let cas = lillux::CasStore::new(h.state_path.join(".ryeos/state/objects"));
    let records = ReleaseRecordStore::for_app_root(&h.state_path);

    let root_thread = "T-bootstrap-run-under-test";
    let run = records
        .begin_catalog_run(
            "bootstrap",
            catalog("bundle-source", "official"),
            "c".repeat(64),
            root_thread,
            None,
        )
        .expect("the bootstrap run record");
    records
        .require_rooted_step("request_authorization", Some(root_thread))
        .expect("a step of the bootstrap chain is rooted");
    records
        .record_completed_step(
            "generation_finalize",
            Some(root_thread),
            vec![CasOutput::object(frozen.manifest_hash.clone())],
            &json!({}),
        )
        .expect("the step record");

    let record = records.read_value(&run).expect("read the run record");
    assert_eq!(record["operation"], "bootstrap", "{record:#}");
    assert_eq!(record["root_thread_id"], root_thread, "{record:#}");
    assert_eq!(record["request_digest"], "c".repeat(64), "{record:#}");
    assert_eq!(
        record["catalog"]["catalog_namespace"], "official",
        "{record:#}"
    );

    let swept = gc(&h).await;
    assert!(
        cas.has_object(&frozen.manifest_hash).unwrap(),
        "an open bootstrap run keeps its step's output: {swept:#}"
    );
    records
        .close_run(&run, ReleaseRunOutcome::Completed(&json!({})))
        .unwrap();
    gc(&h).await;
    assert!(
        !cas.has_object(&frozen.manifest_hash).unwrap(),
        "a finished bootstrap run no longer roots its step outputs"
    );
}

/// A release step whose invoking chain no run record holds is refused typed,
/// and writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_step_from_a_chain_no_record_holds_is_refused_unrooted() {
    let (h, _fixture) = start().await;
    let records = ReleaseRecordStore::for_app_root(&h.state_path);
    records
        .begin_catalog_run(
            "bootstrap",
            catalog("bundle-source", "official"),
            "c".repeat(64),
            "T-some-other-run",
            None,
        )
        .unwrap();
    let error = records
        .begin_step("request_authorization", Some("T-unlaunched-chain"))
        .expect_err("an unheld chain is refused");
    assert!(
        is_typed_refusal(&error, RELEASE_STEP_UNROOTED_CODE),
        "{error:?}"
    );
    assert_eq!(
        records.load_all().unwrap().len(),
        1,
        "no step record written"
    );
}

/// The first release happens once per catalog: a second bootstrap for the
/// same remote and namespace is refused while the first is open or after it
/// completed, and writes no record; another catalog is not affected.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_bootstrap_for_a_catalog_is_refused_and_writes_no_record() {
    let (h, _fixture) = start().await;
    let records = ReleaseRecordStore::for_app_root(&h.state_path);
    let launch = |namespace: &str, thread: &str| {
        records.begin_catalog_run(
            "bootstrap",
            catalog("bundle-source", namespace),
            "c".repeat(64),
            thread,
            None,
        )
    };
    let first = launch("official", "T-first").expect("the first bootstrap");

    let error = launch("official", "T-second").expect_err("refused while open");
    assert!(is_typed_refusal(&error, GENESIS_EXISTS_CODE), "{error:?}");
    assert_eq!(records.load_all().unwrap().len(), 1);

    records
        .close_run(&first, ReleaseRunOutcome::Completed(&json!({})))
        .unwrap();
    let error = launch("official", "T-third").expect_err("refused once completed");
    assert!(is_typed_refusal(&error, GENESIS_EXISTS_CODE), "{error:?}");
    assert_eq!(records.load_all().unwrap().len(), 1);

    launch("another", "T-other-catalog").expect("another catalog has its own genesis");
}

/// Rewrite the node-signed publication policy so the day's cap is `bytes`,
/// before the init completion seals the generation.
fn set_daily_cap(
    state_path: &std::path::Path,
    node: &Ed25519SigningKey,
    bytes: u64,
) -> anyhow::Result<()> {
    let path = state_path.join(".ryeos/node/policies/publication.yaml");
    let raw = std::fs::read_to_string(&path)?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let mut policy: serde_yaml::Value = serde_yaml::from_str(&body)?;
    policy["daily_bytes"] = bytes.into();
    let signed = lillux::signature::sign_content_at(
        &serde_yaml::to_string(&policy)?,
        node,
        "#",
        None,
        common::fast_fixture::FAST_FIXTURE_TIME,
    );
    std::fs::write(&path, signed)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daily_cap_refuses_reads_once_the_day_is_spent() {
    const CAP: u64 = 256 * 1024;
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            set_daily_cap(state_path, &fixture.node, CAP)
        },
        |_| {},
    )
    .await
    .expect("start daemon with a small daily cap");
    let frozen = freeze(&h).await;
    let record = record(&frozen, 0x41, 3600);
    let id = record.id.clone();
    let (status, published) = publish(&h, &record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    assert_eq!(report(&h)["daily_byte_cap"], json!(CAP));

    // Each read of the manifest reserves its size against the cap; the day
    // runs out within a bounded number of reads.
    let path = format!("/published/{id}/blob/{}", frozen.manifest_hash);
    let mut served = 0_u32;
    let refused = loop {
        let (status, headers, body) = h
            .raw_request(reqwest::Method::GET, &path)
            .await
            .expect("GET");
        if status.as_u16() == 200 {
            served += 1;
            assert!(served < 100_000, "the cap never ran out");
            continue;
        }
        break (status.as_u16(), headers, body);
    };
    assert!(served >= 1, "the first read fits under the cap");
    let (status, headers, body) = refused;
    assert_eq!(status, 429);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "publication_quota_exhausted");
    assert!(headers.contains_key(reqwest::header::RETRY_AFTER));
    // An out-of-scope hash still gets its one answer, and a spent day does
    // not turn it into a quota answer.
    let (status, value) = get_json(&h, &format!("/published/{id}/blob/{}", "e".repeat(64))).await;
    assert_eq!(
        (status, &value["error"]["code"]),
        (404, &json!("object_not_in_scope"))
    );
}

/// A bundle whose own manifest does not declare a kind its items have is
/// refused where it is published, by the same rule every puller's lane check
/// applies (`ryeos_bundle::lane`), and nothing is frozen.
#[tokio::test(flavor = "multi_thread")]
async fn a_freeze_of_a_bundle_with_an_undeclared_kind_is_refused_naming_the_kind() {
    let (h, _fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            // The fixture's manifest declares only `config`; a `tool` item
            // directory is then undeclared.
            register_config_fixture_bundle(state_path, "undeclared", fixture, |root| {
                let tools = root.join(".ryeos/tools/fixture-undeclared");
                std::fs::create_dir_all(&tools)?;
                std::fs::write(tools.join("t.yaml"), "# not a declared kind\n")?;
                Ok(())
            })
        },
        |_| {},
    )
    .await
    .expect("start daemon with an undeclared-kind bundle");

    let (status, reply) = service(
        &h,
        "service:publication/freeze",
        json!({ "bundle_name": "undeclared" }),
    )
    .await;
    assert_eq!(status, 422, "{reply:#}");
    assert_eq!(
        reply["code"],
        json!("publication_lane_kind_undeclared"),
        "{reply:#}"
    );
    let message = reply.to_string();
    assert!(
        message.contains("`tool`"),
        "the refusal names the kind: {reply:#}"
    );
    assert!(
        message.contains(".ryeos/tools/fixture-undeclared/t.yaml"),
        "the refusal names the path: {reply:#}"
    );
    // Nothing was frozen: the refusal carries no manifest.
    assert!(reply.get("result").is_none(), "{reply:#}");
}

/// Install a bundle holding only its manifest, signed by the fixture
/// publisher, and register it with the node key.
fn plant_bundle(
    state_path: &std::path::Path,
    fixture: &FastFixture,
    name: &str,
    manifest_body: &str,
) -> anyhow::Result<()> {
    let root = state_path.join(".ryeos/bundles").join(name);
    std::fs::create_dir_all(root.join(".ryeos"))?;
    std::fs::write(
        root.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            manifest_body,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    set_fixture_bundle_modes(&root)?;
    let registrations = state_path.join(".ryeos/node/bundles");
    std::fs::create_dir_all(&registrations)?;
    std::fs::write(
        registrations.join(format!("{name}.yaml")),
        lillux::signature::sign_content_at(
            &format!("kind: node\npath: {}\n", root.canonicalize()?.display()),
            &fixture.node,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

async fn read_index(h: &DaemonHarness, fixture: &FastFixture) -> ServedIndex {
    let (status, value) = get_json(h, "/published/index").await;
    assert_eq!(status, 200, "{value:#}");
    let index: ServedIndex = serde_json::from_value(value).expect("the index parses");
    index
        .verify(&fixture.node.public_key(), lillux::time::unix_secs_now())
        .expect("the index verifies against the node key");
    // How long it stays valid is the node's signed policy, which every shipped
    // profile sets the same.
    let generated = lillux::time::unix_secs_from_iso8601(&index.body.generated_at).unwrap();
    let valid_until = lillux::time::unix_secs_from_iso8601(&index.body.valid_until).unwrap();
    assert_eq!(
        valid_until - generated,
        ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy::as_shipped()
            .index_validity_secs,
        "{:#?}",
        index.body
    );
    index
}

/// A stranger with no credential reads the node-signed index of the live
/// publications. Each entry carries the record hash a pull pins and the
/// `requires_bundles` of the bundle manifest the record binds; the sequence
/// holds while nothing changes and moves up when a retire drops an entry.
#[tokio::test(flavor = "multi_thread")]
async fn the_index_lists_live_publications_with_their_requirements_and_drops_a_retired_one() {
    const NEEDY: &str = "needs-knowledge";
    let (h, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            register_workflow_bundles(state_path, fixture)?;
            plant_bundle(
                state_path,
                fixture,
                NEEDY,
                "name: needs-knowledge\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n- name: knowledge\n  version: ^0.5\n",
            )
        },
        |_| {},
    )
    .await
    .expect("start daemon with a bundle that requires another");

    let base = freeze(&h).await;
    let base_record = record(&base, 0x52, 3600);
    let (status, published) = publish(&h, &base_record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");
    let needy = freeze_named(&h, NEEDY).await;
    let needy_record = record(&needy, 0x51, 3600);
    let (status, published) = publish(&h, &needy_record, &fixture.user).await;
    assert_eq!(status, 200, "{published:#}");

    // The ids sort opposite to the names: the index is ordered by name.
    let index = read_index(&h, &fixture).await;
    assert_eq!(index.body.entries.len(), 2, "{:#?}", index.body);
    assert_eq!(index.body.entries[0].name, BUNDLE);
    let base_entry = index
        .resolve(BUNDLE, &base.version)
        .expect("knowledge resolves");
    assert_eq!(base_entry.id, base_record.id);
    assert_eq!(base_entry.record_hash, base_record.body_hash().unwrap());
    assert!(base_entry.requires.is_empty(), "{base_entry:#?}");
    let needy_entry = index
        .resolve(NEEDY, "1.0.0")
        .expect("the needy bundle resolves");
    assert_eq!(needy_entry.id, needy_record.id);
    assert_eq!(needy_entry.record_hash, needy_record.body_hash().unwrap());
    assert_eq!(
        needy_entry.requires,
        vec![BundleRequirement {
            name: BUNDLE.to_owned(),
            version: "^0.5".to_owned(),
        }]
    );
    let first = index.body.sequence;

    let again = read_index(&h, &fixture).await;
    assert_eq!(again.body.sequence, first, "nothing changed");

    let (status, retired) = service(
        &h,
        "service:publication/retire",
        json!({ "id": base_record.id }),
    )
    .await;
    assert_eq!(status, 200, "{retired:#}");
    let after = read_index(&h, &fixture).await;
    assert_eq!(after.body.sequence, first + 1);
    assert_eq!(after.body.entries.len(), 1, "{:#?}", after.body);
    assert_eq!(after.body.entries[0].name, NEEDY);
    let unknown = after.resolve(BUNDLE, &base.version).unwrap_err();
    assert_eq!(unknown.code(), "index_unknown_name");
}
