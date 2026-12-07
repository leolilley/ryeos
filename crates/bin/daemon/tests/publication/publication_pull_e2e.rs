//! End to end: an operator on one node pulls a bundle another node published.
//!
//! Node A installs the workflow bundles, freezes one and publishes it. Node B
//! is a separate daemon with its own node and operator keys, no remote
//! configured and no copy of the bundle. B's operator runs `bundle/pull` with
//! A's `/published` URL, A's node key fingerprint and the record hash. The
//! pull refuses a wrong node pin, a wrong record hash and a non-https URL
//! without moving a blob, then fetches, verifies and stages the bundle in B's
//! staging area. Nothing is installed or registered, the node still boots, and
//! bundle/list shows the stage as `staged`.

use ryeosd::test_support as common;

use base64::Engine as _;
use common::DaemonHarness;
use common::fast_fixture::{
    FAST_FIXTURE_TIME, FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use lillux::crypto::SigningKey;
use ryeos_engine::trust::PublicationRecord;
use ryeos_node::offline_operation::sign::{Delivery, SignDraft, sign_request_now};
use serde_json::{Value, json};

/// The demo: a bundle with no command registration, so a fresh node whose policy
/// does not name it installs it with no operator step.
const BUNDLE: &str = "ryeos-docs";

async fn service(h: &DaemonHarness, service: &str, params: Value) -> (u16, Value) {
    let (status, body) = h
        .post_execute(service, ".", params)
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn start_publisher() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| register_workflow_bundles(state_path, fixture),
        |_| {},
    )
    .await
    .expect("start the publishing node")
}

/// A second node with its own node and operator keys and only the
/// Core-knowledge profile: it has never seen the published bundle and has no
/// remote. Its publisher pins claim the published bundle's namespace, as an
/// operator who means to install it would pin them.
async fn start_puller() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
        SigningKey::from_bytes(&[0x5b; 32]),
        SigningKey::from_bytes(&[0x5c; 32]),
        |state_path, _, fixture| {
            common::claim_bundles_for_fixture_publishers(state_path, fixture, &[BUNDLE])
        },
    )
    .await
    .expect("start the pulling node")
}

struct Publication {
    id: String,
    record_hash: String,
    node_fingerprint: String,
    url: String,
    version: String,
}

async fn publish_on(a: &DaemonHarness, fixture: &FastFixture) -> Publication {
    publish_bundle_on(a, fixture, BUNDLE).await
}

async fn publish_bundle_on(a: &DaemonHarness, fixture: &FastFixture, bundle: &str) -> Publication {
    let (status, frozen) = service(
        a,
        "service:publication/freeze",
        json!({ "bundle_name": bundle }),
    )
    .await;
    assert_eq!(status, 200, "{frozen:#}");
    let result = &frozen["result"];
    let node_fingerprint = result["node_fingerprint"].as_str().unwrap().to_owned();
    let read_bound = result["largest_file_bytes"]
        .as_u64()
        .unwrap()
        .max(result["manifest_bytes"].as_u64().unwrap())
        .max(ryeos_engine::trust::MIN_PUBLICATION_READ_BYTES);
    let now = lillux::time::unix_secs_now();
    let record = PublicationRecord::new(
        &hex(&[0x41; 16]),
        &hex(&rand::random::<[u8; 16]>()),
        &node_fingerprint,
        result["manifest_hash"].as_str().unwrap(),
        bundle,
        result["publisher_public"].as_str().unwrap(),
        result["bundle_version"].as_str().unwrap(),
        &lillux::time::iso8601_from_unix_secs(now + 3600),
        &lillux::time::iso8601_from_unix_secs(now),
        read_bound,
    );
    let signature = record.sign_operator(&fixture.user).expect("sign");
    let (status, published) = service(
        a,
        "service:publication/publish",
        json!({ "record": record, "signature": signature }),
    )
    .await;
    assert_eq!(status, 200, "{published:#}");
    let record_hash = published["result"]["record_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(record_hash, record.body_hash().unwrap());
    Publication {
        version: result["bundle_version"].as_str().unwrap().to_owned(),
        url: format!("http://{}/published/{}", a.bind, record.id),
        id: record.id,
        record_hash,
        node_fingerprint,
    }
}

async fn pull(b: &DaemonHarness, url: &str, node: &str, expect: &str) -> (u16, Value) {
    service(
        b,
        "service:bundle/pull",
        json!({ "source": url, "node": node, "expect": expect }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_node_pulls_a_published_bundle_with_the_pins_and_only_with_the_pins() {
    let (a, a_fixture) = start_publisher().await;
    let (mut b, _b_fixture) = start_puller().await;
    let publication = publish_on(&a, &a_fixture).await;
    let node_pin = format!("fp:{}", publication.node_fingerprint);

    // Wrong pins and a non-https URL are refused before any blob moves.
    let (status, refused) = pull(
        &b,
        &publication.url,
        &format!("fp:{}", "d".repeat(64)),
        &publication.record_hash,
    )
    .await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused.to_string().contains("publication_node_mismatch"),
        "{refused:#}"
    );
    let (status, refused) = pull(&b, &publication.url, &node_pin, &"0".repeat(64)).await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused.to_string().contains("publication_hash_mismatch"),
        "{refused:#}"
    );
    let (status, refused) = pull(
        &b,
        &format!("http://example.com/published/{}", publication.id),
        &node_pin,
        &publication.record_hash,
    )
    .await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused.to_string().contains("publication_insecure_url"),
        "{refused:#}"
    );
    // Nothing was installed by the refusals.
    assert!(
        !b.state_path.join(".ryeos/bundles").join(BUNDLE).exists(),
        "a refused pull left a bundle behind"
    );

    // The right pins fetch, verify and stage the bundle. Nothing is installed
    // or registered: a live install cannot change the registrations the signed
    // init completion record pins.
    let journal = b.state_path.join(".ryeos/state/node-journal");
    let journal_before = dir_listing(&journal);
    let (status, staged) = pull(&b, &publication.url, &node_pin, &publication.record_hash).await;
    // The 200 answer is the pull thread's terminal write succeeding: the
    // pinned completion record was not touched.
    assert_eq!(status, 200, "{staged:#}");
    let result = &staged["result"];
    assert_eq!(result["status"], "staged", "{staged:#}");
    assert_eq!(result["installed"], false, "{staged:#}");
    assert_eq!(
        result["receipt"],
        "fetched and verified; staged; takes effect at the next start by a signed operation",
        "{staged:#}"
    );
    assert!(
        !staged.to_string().contains("installed to"),
        "the answer must not say installed: {staged:#}"
    );
    let digest = result["tree_digest"]
        .as_str()
        .expect("tree digest")
        .to_owned();
    assert!(
        !b.state_path.join(".ryeos/bundles").join(BUNDLE).exists(),
        "a staged pull put a bundle in the bundle root"
    );
    assert!(
        !b.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{BUNDLE}.yaml"))
            .exists(),
        "a staged pull registered a bundle"
    );
    assert_eq!(
        dir_listing(&journal),
        journal_before,
        "a staged pull wrote to the offline ledger"
    );
    let stage_dir = b
        .state_path
        .join(".ryeos/state/bundle-staging")
        .join(&digest);
    assert!(stage_dir.join("stage.record").is_file());
    assert!(stage_dir.join("tree").is_dir());
    assert!(stage_dir.join("publication.json").is_file());
    assert!(stage_dir.join("manifest.json").is_file());
    assert!(stage_dir.join("origin-public-key.json").is_file());

    // bundle/list shows it as staged and not installed, with what it declares.
    assert_staged_not_installed(&b, &digest).await;

    // The node still boots, the stage survives, and it is still not installed.
    b.restart().await.expect("the node boots with a stage held");
    assert_staged_not_installed(&b, &digest).await;

    // The same bytes pulled again are the same stage.
    let (status, again) = pull(&b, &publication.url, &node_pin, &publication.record_hash).await;
    assert_eq!(status, 200, "{again:#}");
    assert_eq!(again["result"]["tree_digest"], digest, "{again:#}");
    assert_eq!(again["result"]["already_staged"], true, "{again:#}");
}

fn dir_listing(dir: &std::path::Path) -> Vec<(String, u64)> {
    let mut entries: Vec<(String, u64)> = std::fs::read_dir(dir)
        .map(|read| {
            read.map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.metadata().unwrap().len(),
                )
            })
            .collect()
        })
        .unwrap_or_default();
    entries.sort();
    entries
}

async fn assert_staged_not_installed(b: &DaemonHarness, digest: &str) {
    let (status, listed) = service(b, "service:bundle/list", json!({})).await;
    assert_eq!(status, 200, "{listed:#}");
    assert!(
        !listed["result"]["bundles"]
            .as_array()
            .expect("bundles")
            .iter()
            .any(|entry| entry["name"] == BUNDLE),
        "a staged bundle is listed as installed: {listed:#}"
    );
    let staged = listed["result"]["staged"].as_array().expect("staged");
    let entry = staged
        .iter()
        .find(|entry| entry["name"] == BUNDLE)
        .unwrap_or_else(|| panic!("the stage is not listed: {listed:#}"));
    assert_eq!(entry["status"], "staged", "{listed:#}");
    assert_eq!(entry["tree_digest"], digest, "{listed:#}");
    assert!(entry["declared"]["provides_kinds"].is_array(), "{listed:#}");
    assert!(entry.get("lane").is_none(), "{listed:#}");
}

/// The unpinned publisher: A holds a bundle whose manifest is signed by a key
/// A pins and B does not.
const UNPINNED_BUNDLE: &str = "unpinned-demo";

fn stranger_key() -> SigningKey {
    SigningKey::from_bytes(&[0x77; 32])
}

async fn start_publisher_with_stranger_bundle() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            let stranger = stranger_key();
            common::pin_signer(
                state_path,
                &stranger.verifying_key(),
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::publisher_default()
                    .with_publisher_claims(&[UNPINNED_BUNDLE], &[]),
            );
            register_config_fixture_bundle(state_path, UNPINNED_BUNDLE, fixture, |_| Ok(()))?;
            // The fixture signs the manifest with the shared fixture publisher;
            // sign it with the stranger instead.
            let manifest = state_path
                .join(".ryeos/bundles")
                .join(UNPINNED_BUNDLE)
                .join(".ryeos/manifest.yaml");
            let body =
                lillux::signature::strip_signature_lines(&std::fs::read_to_string(&manifest)?);
            std::fs::write(
                &manifest,
                lillux::signature::sign_content_at(&body, &stranger, "#", None, FAST_FIXTURE_TIME),
            )?;
            Ok(())
        },
        |_| {},
    )
    .await
    .expect("start the publishing node")
}

fn signer_files(h: &DaemonHarness) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(ryeos_engine::trust::signers_dir(&h.state_path))
        .expect("read signer registry")
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn a_publication_signed_by_a_publisher_the_puller_does_not_trust_is_refused_and_changes_nothing()
 {
    let (a, a_fixture) = start_publisher_with_stranger_bundle().await;
    let (mut b, _b_fixture) = start_puller().await;
    let publication = publish_bundle_on(&a, &a_fixture, UNPINNED_BUNDLE).await;
    let node_pin = format!("fp:{}", publication.node_fingerprint);
    let signers_before = signer_files(&b);

    let (status, refused) = pull(&b, &publication.url, &node_pin, &publication.record_hash).await;
    assert_eq!(status, 422, "{refused:#}");
    let text = refused.to_string();
    assert!(
        text.contains("publication_publisher_unpinned"),
        "{refused:#}"
    );
    let stranger_fp = lillux::signature::compute_fingerprint(&stranger_key().verifying_key());
    assert!(text.contains(&stranger_fp), "{refused:#}");
    // The refusal carries the publisher's key as data, and a pin command with
    // the key filled in but a placeholder where the fingerprint to trust goes:
    // the delivered fingerprint is never offered as the thing to confirm.
    let stranger_public =
        base64::engine::general_purpose::STANDARD.encode(stranger_key().verifying_key().as_bytes());
    assert!(text.contains(&stranger_public), "{refused:#}");
    assert!(
        text.contains(&format!(
            "ryeos trust pin --role publisher --key {stranger_public} --publisher <fingerprint you obtained from the publisher, out of band>"
        )),
        "{refused:#}"
    );
    assert!(
        text.contains("queued and applies at the next restart"),
        "{refused:#}"
    );
    assert!(
        !text.contains(&format!("--publisher fp:{stranger_fp}"))
            && !text.contains(&format!("--publisher {stranger_fp}")),
        "{refused:#}"
    );

    // Nothing was installed and the pull added no trust.
    assert!(
        !b.state_path
            .join(".ryeos/bundles")
            .join(UNPINNED_BUNDLE)
            .exists(),
        "a refused pull left a bundle behind"
    );
    assert!(
        !b.state_path
            .join(".ryeos/node/bundles")
            .join(format!("{UNPINNED_BUNDLE}.yaml"))
            .exists(),
        "a refused pull registered a bundle"
    );
    assert_eq!(
        signer_files(&b),
        signers_before,
        "the pull changed B's trust"
    );

    // Pin the publisher's key through the running node's queue, naming the
    // fingerprint the operator obtained out of band. Nothing changes until the
    // node restarts, and a pull in between is still refused.
    let request_digest = queue_pin(&b, &stranger_key(), &stranger_fp).await;
    assert_eq!(
        signer_files(&b),
        signers_before,
        "a queued pin changed B's trust before the restart"
    );
    let (status, still) = pull(&b, &publication.url, &node_pin, &publication.record_hash).await;
    assert_eq!(status, 422, "{still:#}");
    assert!(
        still.to_string().contains("publication_publisher_unpinned"),
        "{still:#}"
    );

    // The restart applies the queued pin, and the pull then stages the bundle.
    b.stop_gracefully().await.expect("stop the puller");
    b.respawn_with(|_| {}).await.expect("the puller boots");
    assert_ne!(
        signer_files(&b),
        signers_before,
        "the restart did not apply the queued pin ({request_digest})"
    );
    let (status, staged) = pull(&b, &publication.url, &node_pin, &publication.record_hash).await;
    assert_eq!(status, 200, "{staged:#}");
    assert_eq!(staged["result"]["status"], "staged", "{staged:#}");
}

async fn get_signed(b: &DaemonHarness, path: &str) -> (u16, Value) {
    let user_key = b.user_key.as_ref().expect("fast fixture operator key");
    let node_key = b.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new().get(format!("http://{}{path}", b.bind));
    for (name, value) in
        common::build_signed_headers_for_bytes(user_key, node_key, "GET", path, b"")
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("get");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

/// Queue a `node.trust.pin` of `publisher` as a publisher key, signed by the
/// node's operator against the running node's facts, naming `expected` as the
/// fingerprint the key must have. Returns the request digest.
async fn queue_pin(b: &DaemonHarness, publisher: &SigningKey, expected: &str) -> String {
    const OPERATION: &str = "node.trust.pin";
    let operator = b.user_key.clone().expect("fast fixture operator key");
    let (status, report) = get_signed(b, "/offline-operations/facts").await;
    assert!(
        (200..300).contains(&status),
        "facts route: {status} {report}"
    );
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
    let document = ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(publisher.verifying_key().as_bytes())
        ),
        fingerprint: expected.to_owned(),
        owner: "unpinned-demo publisher".to_owned(),
        namespaces: Vec::new(),
        runtime_authority: std::collections::BTreeMap::new(),
    }
    .to_toml()
    .into_bytes();
    let delivery: Delivery = sign_request_now(
        SignDraft {
            node_fingerprint: report["node_fingerprint"]
                .as_str()
                .expect("node fingerprint")
                .to_owned(),
            operation: OPERATION.to_owned(),
            arguments: serde_json::to_value(
                ryeos_node::offline_operation::handlers::TrustPinArguments {
                    role: "publisher".to_owned(),
                    expected_fingerprint: expected.to_owned(),
                    spaces: Vec::new(),
                    kinds: Vec::new(),
                    projects: Vec::new(),
                    namespaces: vec![UNPINNED_BUNDLE.to_owned()],
                    runtime_authority: Vec::new(),
                },
            )
            .expect("arguments"),
            inputs: std::collections::BTreeMap::from([("signer".to_owned(), document)]),
            expected_result: Default::default(),
            pins,
            lifetime_minutes: None,
            remote: None,
        },
        &operator,
    )
    .expect("sign the pin");
    let request_digest = delivery.request.digest().expect("request digest");
    let (status, reply) = b
        .post_json(
            "/offline-operations",
            serde_json::to_value(&delivery).expect("delivery json"),
        )
        .await
        .expect("post the request");
    assert!(status.is_success(), "{status}: {reply}");
    assert_eq!(reply["request_digest"], request_digest, "{reply}");
    request_digest
}

/// The registry name every registry test pins.
const REGISTRY: &str = "pub";

fn puller_node_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5b; 32])
}

/// A puller whose registry pin (signed by its own node key) and optionally a
/// seeded high-water are written before it starts.
async fn start_puller_pinning(
    registry_url: String,
    pinned_fingerprint: String,
    seeded_high_water: Option<(u64, String)>,
) -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
        puller_node_key(),
        SigningKey::from_bytes(&[0x5c; 32]),
        move |app_root, _, fixture| {
            common::claim_bundles_for_fixture_publishers(app_root, fixture, &[BUNDLE])?;
            ryeos_api::registry_pin::write_registry_pin(
                app_root,
                &puller_node_key(),
                REGISTRY,
                &registry_url,
                &pinned_fingerprint,
            )?;
            if let Some((sequence, digest)) = &seeded_high_water {
                let path = ryeos_api::registry_pin::high_water_path(app_root, REGISTRY)?;
                let dir = path.parent().expect("high-water directory");
                std::fs::create_dir_all(app_root.join(".ryeos/state"))?;
                lillux::create_dir_exact_mode(dir, 0o700)?;
                lillux::atomic_write_private(
                    &path,
                    json!({ "sequence": sequence, "entries_digest": digest })
                        .to_string()
                        .as_bytes(),
                )?;
            }
            Ok(())
        },
    )
    .await
    .expect("start the pulling node with a registry pin")
}

fn high_water_file(b: &DaemonHarness) -> std::path::PathBuf {
    ryeos_api::registry_pin::high_water_path(&b.state_path, REGISTRY).expect("high-water path")
}

fn assert_nothing_staged(b: &DaemonHarness) {
    assert!(
        dir_listing(&b.state_path.join(".ryeos/state/bundle-staging")).is_empty(),
        "a refused pull staged something"
    );
    assert!(
        !b.state_path.join(".ryeos/bundles").join(BUNDLE).exists(),
        "a refused pull left a bundle behind"
    );
}

/// Every stage record on the node.
fn stage_records(b: &DaemonHarness) -> Vec<std::path::PathBuf> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|name| name == "stage.record") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&b.state_path.join(".ryeos/state/bundle-staging"), &mut out);
    out
}

async fn pull_by_name(b: &DaemonHarness, version: &str) -> (u16, Value) {
    service(
        b,
        "service:bundle/pull",
        json!({
            "source": format!("{BUNDLE}@{version}"),
            "from": REGISTRY,
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_by_name_and_version_through_a_pinned_registry_stages_the_bundle() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let (b, _b_fixture) = start_puller_pinning(
        format!("http://{}", a.bind),
        publication.node_fingerprint.clone(),
        None,
    )
    .await;

    let (status, staged) = pull_by_name(&b, &publication.version).await;
    assert_eq!(status, 200, "{staged:#}");
    // A bundle that requires nothing is a plan of one.
    let answer = &staged["result"];
    assert_eq!(answer["registry"], REGISTRY, "{staged:#}");
    let plan = answer["plan"].as_array().expect("the plan");
    assert_eq!(plan.len(), 1, "{staged:#}");
    assert_eq!(plan[0]["name"], BUNDLE, "{staged:#}");
    assert_eq!(
        plan[0]["record_hash"], publication.record_hash,
        "{staged:#}"
    );
    let stages = answer["stages"].as_array().expect("the stages");
    assert_eq!(stages.len(), 1, "{staged:#}");
    let result = &stages[0];
    assert_eq!(result["status"], "staged", "{staged:#}");
    assert_eq!(result["installed"], false, "{staged:#}");
    assert_eq!(result["registry"], REGISTRY, "{staged:#}");
    assert!(result["index_sequence"].is_u64(), "{staged:#}");
    assert_eq!(result["index_entry_id"], publication.id, "{staged:#}");
    // The node-signed stage record carries the index position, so apply can
    // put it in the lane marker.
    let sequence = result["index_sequence"].as_u64().unwrap();
    let records = stage_records(&b);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = std::fs::read_to_string(&records[0]).unwrap();
    assert!(
        record.contains(&format!("\"index_sequence\":{sequence}")),
        "{record}"
    );
    assert!(
        high_water_file(&b).is_file(),
        "the pull did not record the index high-water"
    );
    assert!(
        !b.state_path.join(".ryeos/bundles").join(BUNDLE).exists(),
        "a staged pull put a bundle in the bundle root"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_by_name_of_an_unknown_version_is_refused_naming_the_versions() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let (b, _b_fixture) = start_puller_pinning(
        format!("http://{}", a.bind),
        publication.node_fingerprint.clone(),
        None,
    )
    .await;

    let (status, refused) = pull_by_name(&b, "9.9.9").await;
    assert_ne!(status, 200, "{refused:#}");
    let text = refused.to_string();
    assert!(text.contains("index_unknown_version"), "{refused:#}");
    assert!(text.contains(&publication.version), "{refused:#}");
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_lower_index_is_refused_and_stages_nothing() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let (b, _b_fixture) = start_puller_pinning(
        format!("http://{}", a.bind),
        publication.node_fingerprint.clone(),
        Some((1000, "a".repeat(64))),
    )
    .await;
    let before = std::fs::read(high_water_file(&b)).expect("the seeded high-water");

    let (status, refused) = pull_by_name(&b, &publication.version).await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused.to_string().contains("index_rollback_refused"),
        "{refused:#}"
    );
    assert_eq!(
        std::fs::read(high_water_file(&b)).expect("the high-water"),
        before,
        "a refused replay changed the high-water"
    );
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_index_signed_by_another_key_is_refused() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let (b, _b_fixture) =
        start_puller_pinning(format!("http://{}", a.bind), "d".repeat(64), None).await;

    let (status, refused) = pull_by_name(&b, &publication.version).await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused.to_string().contains("publication_node_mismatch"),
        "{refused:#}"
    );
    assert!(
        !high_water_file(&b).exists(),
        "a refused index advanced the high-water"
    );
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_by_name_with_both_forms_is_refused() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let (b, _b_fixture) = start_puller_pinning(
        format!("http://{}", a.bind),
        publication.node_fingerprint.clone(),
        None,
    )
    .await;

    let (status, refused) = service(
        &b,
        "service:bundle/pull",
        json!({
            "source": publication.url,
            "node": format!("fp:{}", publication.node_fingerprint),
            "expect": publication.record_hash,
            "from": REGISTRY,
        }),
    )
    .await;
    assert_eq!(status, 400, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("publication_request_form_invalid"),
        "{refused:#}"
    );
    assert_nothing_staged(&b);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_by_name_without_from_on_a_node_pinning_two_registries_is_refused_naming_them() {
    let (a, a_fixture) = start_publisher().await;
    let publication = publish_on(&a, &a_fixture).await;
    let registry_url = format!("http://{}", a.bind);
    let fingerprint = publication.node_fingerprint.clone();
    let (b, _b_fixture) =
        DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
            puller_node_key(),
            SigningKey::from_bytes(&[0x5c; 32]),
            move |app_root, _, _| {
                for name in [REGISTRY, "mirror"] {
                    ryeos_api::registry_pin::write_registry_pin(
                        app_root,
                        &puller_node_key(),
                        name,
                        &registry_url,
                        &fingerprint,
                    )?;
                }
                Ok(())
            },
        )
        .await
        .expect("start the pulling node with two registry pins");

    let (status, refused) = service(
        &b,
        "service:bundle/pull",
        json!({ "source": format!("{BUNDLE}@{}", publication.version) }),
    )
    .await;
    assert_eq!(status, 422, "{refused:#}");
    let text = refused.to_string();
    assert!(text.contains("registry_choice_required"), "{refused:#}");
    assert!(text.contains(&format!("mirror, {REGISTRY}")), "{refused:#}");
    assert_nothing_staged(&b);
    assert!(
        !high_water_file(&b).exists(),
        "a refused choice fetched an index"
    );
}
