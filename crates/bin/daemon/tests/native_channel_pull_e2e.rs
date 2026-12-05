//! End to end: a puller resolves `<set>@<channel>` through a pinned registry
//! and stages the exact catalog coordinate's closure without any key.
//!
//! The registry node holds a signed catalog (published through the node's
//! `bundle-catalog` services by the shared catalog fixture) and publishes a
//! signed catalog channel pointer for it. The puller pins the registry, names
//! the registry's node key as the catalog publisher in its own
//! `bundle_publication` policy and trusts that key. A pull of
//! `core-set@stable` then answers `native_install_staged` for the exact
//! coordinate, with the closure in the puller's content store and the
//! channel's high-water recorded; a resolve-only pull changes nothing; an
//! older pointer is refused as a rollback; an unpublished channel is unknown.
//!
//! Run notes: this suite needs
//! `--features scheduling,model-provider-setup -- --test-threads 1`.

use ryeosd::test_support as common;

use base64::Engine as _;
use common::DaemonHarness;
use common::catalog_fixture::{
    CatalogAuthority, PublishedTestCatalog, TestCatalogSpec, plant_catalog_authority,
    publish_test_catalog,
};
use common::fast_fixture::{FastFixture, register_bundle_source_composition};
use lillux::crypto::{SigningKey, VerifyingKey};
use ryeos_engine::trust::{PublicationRecord, SignedCatalogChannelPointer};
use serde_json::{Value, json};

const NAMESPACE: &str = "official";
const SET: &str = "core-set";
const CHANNEL: &str = "stable";
/// The registry name the puller pins.
const REGISTRY: &str = "pub";

fn puller_node_key() -> SigningKey {
    SigningKey::from_bytes(&[0x5b; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn service(h: &DaemonHarness, service: &str, params: Value) -> (u16, Value) {
    let (status, body) = h
        .post_execute(service, ".", params)
        .await
        .expect("post /execute");
    (status.as_u16(), body)
}

fn node_fingerprint(fixture: &FastFixture) -> String {
    lillux::signature::compute_fingerprint(&fixture.node.verifying_key())
}

/// A registry node with the bundle-source composition, whose policy
/// authorizes the `official` catalog under the node's own key (the key a
/// publishing node verifies catalogs against), with the operator as the
/// authorized uploader.
async fn start_registry() -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            // The catalog services (`bundle-catalog/upload` and `publish`)
            // ship in the bundle-source composition.
            register_bundle_source_composition(state_path, fixture)?;
            let operator = lillux::signature::compute_fingerprint(&fixture.user.verifying_key());
            let publisher = fixture.node.verifying_key();
            plant_catalog_authority(
                state_path,
                fixture,
                &[CatalogAuthority {
                    namespace: NAMESPACE,
                    publisher: &publisher,
                    authorized_uploaders: &[operator],
                }],
            )
        },
        |_| {},
    )
    .await
    .expect("start the registry node")
}

/// A puller that pins the registry, names `publisher` as the catalog
/// publisher of `official` and trusts that key.
async fn start_puller(
    registry_url: String,
    registry_node: String,
    publisher: VerifyingKey,
) -> (DaemonHarness, FastFixture) {
    DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
        puller_node_key(),
        SigningKey::from_bytes(&[0x5c; 32]),
        move |app_root, _, fixture| {
            ryeos_api::registry_pin::write_registry_pin(
                app_root,
                &puller_node_key(),
                REGISTRY,
                &registry_url,
                &registry_node,
            )?;
            plant_catalog_authority(
                app_root,
                fixture,
                &[CatalogAuthority {
                    namespace: NAMESPACE,
                    publisher: &publisher,
                    authorized_uploaders: &[],
                }],
            )
        },
    )
    .await
    .expect("start the pulling node")
}

/// Publish a record of `pointer`, signed by the registry's operator, with the
/// pointer document carried in the request. Returns the record id.
async fn publish_pointer_record(
    registry: &DaemonHarness,
    fixture: &FastFixture,
    pointer: &SignedCatalogChannelPointer,
) -> String {
    let pointer_bytes = pointer.canonical_bytes().expect("the pointer's bytes");
    let pointer_hash = lillux::sha256_hex(&pointer_bytes);
    let now = lillux::time::unix_secs_now();
    let record = PublicationRecord::new_channel_pointer(
        &hex(&rand::random::<[u8; 16]>()),
        &hex(&rand::random::<[u8; 16]>()),
        &node_fingerprint(fixture),
        &pointer_hash,
        SET,
        &base64::engine::general_purpose::STANDARD.encode(fixture.node.verifying_key().as_bytes()),
        CHANNEL,
        &lillux::time::iso8601_from_unix_secs(now + 3600),
        &lillux::time::iso8601_from_unix_secs(now),
        1 << 20,
    );
    let signature = record
        .sign_operator(&fixture.user)
        .expect("sign the record");
    let (status, published) = service(
        registry,
        "service:publication/publish",
        json!({
            "record": record,
            "signature": signature,
            "pointer": base64::engine::general_purpose::STANDARD.encode(&pointer_bytes),
        }),
    )
    .await;
    assert_eq!(status, 200, "{published:#}");
    assert_eq!(
        published["result"]["record_hash"],
        record.body_hash().unwrap(),
        "{published:#}"
    );
    record.id
}

async fn pull(b: &DaemonHarness, source: &str, resolve_only: bool) -> (u16, Value) {
    service(
        b,
        "service:bundle/pull",
        json!({ "source": source, "from": REGISTRY, "resolve_only": resolve_only }),
    )
    .await
}

fn assert_receipt_names(result: &Value, catalog: &PublishedTestCatalog) {
    assert_eq!(result["catalog_namespace"], NAMESPACE, "{result:#}");
    assert_eq!(result["set"], SET, "{result:#}");
    assert_eq!(result["channel"], CHANNEL, "{result:#}");
    assert_eq!(result["sequence"], catalog.sequence, "{result:#}");
    let coordinate = &result["coordinate"];
    assert_eq!(
        coordinate["catalog_publication_attestation_hash"],
        catalog.catalog_publication_attestation_hash,
        "{result:#}"
    );
    assert_eq!(
        coordinate["catalog_publication_hash"], catalog.catalog_publication_hash,
        "{result:#}"
    );
    assert_eq!(
        coordinate["catalog_snapshot_hash"], catalog.catalog_snapshot_hash,
        "{result:#}"
    );
    assert_eq!(
        coordinate["set_attestation_hash"], catalog.set_attestation_hash,
        "{result:#}"
    );
    assert_eq!(coordinate["set_hash"], catalog.set_hash, "{result:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn native_pull_resolves_a_channel_and_stages_the_closure_keylessly() {
    let (registry, registry_fixture) = start_registry().await;
    let registry_node = node_fingerprint(&registry_fixture);
    let publisher = &registry_fixture.node;

    // Two catalogs on the registry: the channel moves from sequence 0 to 1.
    let first = publish_test_catalog(
        &registry,
        &TestCatalogSpec {
            publisher,
            namespace: NAMESPACE,
            set_name: SET,
            channel: CHANNEL,
            release_label: "1.0.0",
            previous: None,
        },
    )
    .await
    .expect("publish the genesis catalog");
    assert_eq!(first.sequence, 0);
    let current = publish_test_catalog(
        &registry,
        &TestCatalogSpec {
            publisher,
            namespace: NAMESPACE,
            set_name: SET,
            channel: CHANNEL,
            release_label: "1.1.0",
            previous: Some(&first),
        },
    )
    .await
    .expect("publish the successor catalog");
    assert_eq!(current.sequence, 1);
    assert_ne!(
        current.catalog_publication_attestation_hash,
        first.catalog_publication_attestation_hash,
    );

    // The pointer's sequence is the catalog publication's own.
    let pointer = current
        .signed_channel_pointer(publisher)
        .expect("sign the pointer");
    assert_eq!(pointer.body.sequence, current.sequence);
    let current_record = publish_pointer_record(&registry, &registry_fixture, &pointer).await;

    let (puller, _puller_fixture) = start_puller(
        format!("http://{}", registry.bind),
        registry_node.clone(),
        publisher.verifying_key(),
    )
    .await;
    let source = format!("{SET}@{CHANNEL}");
    let puller_cas = lillux::CasStore::new(puller.state_path.join(".ryeos/state/objects"));
    let high_water = puller
        .state_path
        .join(".ryeos/state/registry-channels")
        .join(&registry_node)
        .join(NAMESPACE)
        .join(SET)
        .join(format!("{CHANNEL}.json"));

    // A resolve-only pull names the coordinate and writes nothing.
    let (status, resolved) = pull(&puller, &source, true).await;
    assert_eq!(status, 200, "{resolved:#}");
    assert_eq!(
        resolved["result"]["status"], "native_channel_resolved",
        "{resolved:#}"
    );
    assert_receipt_names(&resolved["result"], &current);
    assert!(
        !high_water.exists(),
        "a resolve-only pull wrote the channel high-water"
    );
    for hash in &current.object_hashes {
        assert!(
            !puller_cas.has_object(hash).expect("read the puller store"),
            "a resolve-only pull stored object {hash}"
        );
    }

    // The pull stages the exact coordinate's closure.
    let (status, staged) = pull(&puller, &source, false).await;
    assert_eq!(status, 200, "{staged:#}");
    let result = &staged["result"];
    assert_eq!(result["status"], "native_install_staged", "{staged:#}");
    assert_receipt_names(result, &current);
    for hash in &current.object_hashes {
        assert!(
            puller_cas.has_object(hash).expect("read the puller store"),
            "the closure object {hash} is not in the puller's store"
        );
    }
    for hash in &current.blob_hashes {
        assert!(
            puller_cas.has_blob(hash).expect("read the puller store"),
            "the closure blob {hash} is not in the puller's store"
        );
    }

    // The channel's high-water names the admitted coordinate, privately.
    assert!(
        high_water.is_file(),
        "the pull recorded no channel high-water"
    );
    let recorded: Value =
        serde_json::from_slice(&std::fs::read(&high_water).expect("read the high-water"))
            .expect("the high-water is JSON");
    assert_eq!(recorded["sequence"], current.sequence, "{recorded:#}");
    assert_eq!(
        recorded["catalog_publication_attestation_hash"],
        current.catalog_publication_attestation_hash,
        "{recorded:#}"
    );
    assert_eq!(
        lillux::permission_mode_for_test(&high_water).expect("high-water mode") & 0o777,
        0o600
    );

    // A channel the registry does not publish, and a set it does not know,
    // read alike.
    for unlisted in [format!("{SET}@beta"), "no-such-set@stable".to_owned()] {
        let (status, refused) = pull(&puller, &unlisted, false).await;
        assert_ne!(status, 200, "{refused:#}");
        assert!(
            refused.to_string().contains("catalog_channel_unknown"),
            "{refused:#}"
        );
    }

    // The registry now serves an older pointer for the channel (the earlier
    // record is retired so the index lists the later one): the puller has
    // seen sequence 1 and refuses sequence 0, leaving its high-water alone.
    let before = std::fs::read(&high_water).expect("read the high-water");
    let (status, retired) = service(
        &registry,
        "service:publication/retire",
        json!({ "id": current_record }),
    )
    .await;
    assert_eq!(status, 200, "{retired:#}");
    let older = first
        .signed_channel_pointer(publisher)
        .expect("sign the older pointer");
    assert_eq!(older.body.sequence, first.sequence);
    publish_pointer_record(&registry, &registry_fixture, &older).await;
    let (status, refused) = pull(&puller, &source, false).await;
    assert_ne!(status, 200, "{refused:#}");
    assert!(
        refused
            .to_string()
            .contains("catalog_channel_rollback_refused"),
        "{refused:#}"
    );
    assert_eq!(
        std::fs::read(&high_water).expect("read the high-water"),
        before,
        "a refused rollback changed the high-water"
    );
}
