//! Two-daemon end-to-end proof that a large-content product crosses between
//! nodes and lands resident.
//!
//! ORIGIN publishes a product whose manifest names a file held in its
//! large-object store, together with the witness attestation and the origin
//! admission. HOSTED is configured with a remote entry for ORIGIN (pinned
//! signing key, principal id, site id), a remote-principal grant for ORIGIN's
//! operator bound to ORIGIN's site, and a remote-node grant for ORIGIN's node
//! key. ORIGIN holds a remote entry named `hosted` so the push service can
//! address HOSTED.
//!
//! Scenarios that drive HOSTED directly sign their requests exactly as the
//! origin's configured-operator client does: the operator key signs the
//! request and ORIGIN's node key co-signs it as the forwarding authority.
//!
//! The product's file keeps the store's own sidecar chunk size, because a
//! hosted store admits only manifests whose sidecar chunk size equals its own.
//! The file is therefore a few MiB in a single sidecar chunk: it crosses
//! several 512 KiB wire chunks, but not two sidecar chunks.

use ryeosd::test_support as common;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use ryeos_state::LargeObjectStore;
use ryeos_state::external_content::products::publication::{
    ProductCaptureCoordinate, publish_product_witness,
};
use ryeos_state::external_content::products::{
    PRODUCT_DECLARATIONS_SCHEMA, ProductBounds, ProductCaptureEvidence, ProductDeclaration,
    ProductDeclarations, ProductProducerAdmission, ProductShape, ProductStorage,
};
use ryeos_state::object_closure::ObjectClosureLimits;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

/// Wire chunk length shared by the stage and read services.
const WIRE_CHUNK_BYTES: usize = 512 * 1024;
/// Byte bound every request carries; above the product, below the policy.
const MAXIMUM_BYTES: u64 = 8 * 1024 * 1024;
/// The product's file: six and a half wire chunks plus a few bytes, so the
/// last wire chunk is partial and not aligned to a wire boundary.
const PAYLOAD_BYTES: usize = 3 * 1024 * 1024 + WIRE_CHUNK_BYTES / 2 + 17;
const PRODUCT_ROOT: &str = "T-00000000-0000-0000-0000-000000000001";
const PRODUCT_TERMINAL: &str = "T-00000000-0000-0000-0000-000000000002";
const HOSTED_REMOTE: &str = "hosted";
const ORIGIN_REMOTE: &str = "origin";

/// Capabilities granted to the origin operator and node on HOSTED.
const PUSH_SCOPES: &[&str] = &[
    "ryeos.execute.service.external-content/product-offer",
    "ryeos.execute.service.external-content/product-accept",
    "ryeos.execute.service.objects/stage-chunk",
];

/// What the origin NODE's grant on HOSTED carries: the push capabilities plus
/// the authority to co-sign forwarded operator requests, without which the
/// hosted node refuses the operator's forwarding proof.
const ORIGIN_NODE_SCOPES: &[&str] = &[
    "ryeos.execute.service.external-content/product-offer",
    "ryeos.execute.service.external-content/product-accept",
    "ryeos.execute.service.objects/stage-chunk",
    ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE,
];

/// Capabilities a pulling node needs on ORIGIN to read a closure, its
/// admission and the large-object chunks.
const PULL_SCOPES: &[&str] = &[
    "ryeos.execute.service.objects/get",
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/closure/get",
    "ryeos.execute.service.objects/closure/describe",
    "ryeos.execute.service.admission/attestations-for-subject",
    "ryeos.execute.service.admission/status",
];

fn hosted_node_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[71_u8; 32])
}

fn hosted_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[72_u8; 32])
}

/// A second remote operator, admitted on HOSTED for ORIGIN's site, standing
/// for a different principal speaking for the same origin.
fn second_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[73_u8; 32])
}

fn puller_node_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[74_u8; 32])
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn site_of(node_key: &Ed25519SigningKey) -> String {
    format!("site:{}", fingerprint(node_key))
}

fn daemon_identity(state_path: &Path) -> Result<NodeIdentity> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))
}

/// Open a stopped daemon's node store through the native test gate. The owner
/// stays on the opening thread, so callers hold it only across synchronous
/// code.
fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity = daemon_identity(state_path)?;
    let signer = Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, Arc::new(head_trust))
}

fn remote_config(
    name: &str,
    url: String,
    node_key: &Ed25519SigningKey,
    site_id: &str,
) -> ryeos_api::remote::config::RemoteConfig {
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(node_key.public_key().raw_bytes());
    ryeos_api::remote::config::RemoteConfig {
        name: name.to_owned(),
        url: Some(url),
        reachability: Default::default(),
        principal_id: format!("fp:{}", fingerprint(node_key)),
        signing_key: format!("ed25519:{public_key}"),
        site_id: site_id.to_owned(),
        vault_fingerprint: format!("sha256:{name}-fixture-vault"),
        ingest_ignore: Some(ryeos_app::ignore::IgnoreConfig { patterns: vec![] }),
        project_bindings: HashMap::new(),
    }
}

fn install_single_remote(
    state_path: &Path,
    remote: ryeos_api::remote::config::RemoteConfig,
) -> Result<()> {
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf()).node_signing_key_path(),
    )?;
    ryeos_api::remote::config::write_remote_pin(
        state_path,
        node.signing_key(),
        &remote,
        ryeos_api::remote::config::PinSource::ExpectedFingerprint,
        None,
    )?;
    Ok(())
}

fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

/// Register `added` on HOSTED as an Active Operator-role signer, so HOSTED
/// admits it as an operator when it arrives as an origin-bound remote
/// principal. Only the configured operator key or an Operator signer here is
/// an operator; another key of HOSTED's operator's principal is not.
fn register_hosted_operator(state_path: &Path, added: &Ed25519SigningKey) -> Result<()> {
    common::pin_signer(
        state_path,
        &added.public_key(),
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::operator_default(),
    );
    Ok(())
}

fn scope_strings(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

/// Admit `remote_node` on the daemon at `state_path` as a remote node of
/// `remote_site_id`.
fn authorize_remote_node(
    state_path: &Path,
    local: &FastFixture,
    remote_node: &Ed25519SigningKey,
    remote_site_id: &str,
    scopes: &[&str],
) -> Result<()> {
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(remote_node.public_key().raw_bytes());
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(remote_node),
        &public_key,
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "product-transport-peer",
            &scope_strings(scopes),
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        remote_site_id,
        &local.node,
    )?;
    Ok(())
}

/// Admit `remote_principal` on the daemon at `state_path` as a remote operator
/// bound to `remote_site_id`.
fn authorize_remote_principal(
    state_path: &Path,
    remote_principal: &Ed25519SigningKey,
    remote_site_id: &str,
    scopes: &[&str],
) -> Result<()> {
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(remote_principal.public_key().raw_bytes());
    let identity = daemon_identity(state_path)?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &authorized_keys_dir(state_path),
        &fingerprint(remote_principal),
        &public_key,
        &ryeos_node_runtime::identity::GrantContent::direct_any(
            // The identity the registry gives the key once it is pinned, so a
            // grant it passes on is judged as its holder's.
            ryeos_engine::trust::TrustStore::load_node_registry(state_path)
                .ok()
                .and_then(|trust| {
                    ryeos_node_runtime::identity::identity_of_key(
                        &trust,
                        &fingerprint(remote_principal),
                    )
                    .ok()
                })
                .unwrap_or_else(ryeos_node_runtime::grant_body::test_identity),
            "product-transport-operator",
            &scope_strings(scopes),
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "test-fixture",
            ),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        &identity,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        false,
        Some(remote_site_id),
        false,
    )?;
    Ok(())
}

/// Deterministic incompressible bytes.
fn large_payload() -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut bytes = Vec::with_capacity(PAYLOAD_BYTES);
    while bytes.len() < PAYLOAD_BYTES {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(PAYLOAD_BYTES);
    bytes
}

/// What ORIGIN published, and the bytes behind it.
struct Published {
    witness_hash: String,
    admission_hash: String,
    manifest_hash: String,
    file_sha256: String,
    size: u64,
    chunk_size: u64,
    chunk_hashes: Vec<String>,
    payload: Vec<u8>,
}

/// Ingest `payload` into the stopped daemon's large-object store, then publish
/// its manifest, a node-signed witness owned by `owner_principal`, and the
/// node's admission of the witness. Synchronous so the store owner never
/// crosses an await.
fn publish_large_product(
    state_path: &Path,
    scratch: &Path,
    payload: &[u8],
    owner_principal: &str,
) -> Result<Published> {
    let identity = daemon_identity(state_path)?;
    let signer = NodeIdentitySigner::from_identity(&identity);
    let store = open_daemon_state(state_path)?;
    let authority = store.pinned_state_authority()?;

    let large = LargeObjectStore::open_or_create_under(authority.runtime_directory())?;
    std::fs::create_dir_all(scratch)?;
    std::fs::write(scratch.join("payload.bin"), payload)?;
    let directory = lillux::PinnedDirectory::open(scratch)?.context("open payload directory")?;
    let file = directory
        .open_regular(std::ffi::OsStr::new("payload.bin"), false)?
        .context("open payload file")?;
    let source_identity = ryeos_state::PinnedLargeObjectSourceIdentity {
        file: lillux::pinned_regular_file_identity(&file)?,
        size: u64::try_from(payload.len())?,
    };
    let ingested = large.ingest_open_regular(file, source_identity, "payload.bin", None)?;
    let entry = ryeos_state::objects::ExternalLargeContentManifestEntry {
        path: "content".to_owned(),
        kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
        mode: Some(493),
        blob_hash: None,
        file_sha256: Some(ingested.file_sha256.clone()),
        size: Some(ingested.size),
        chunk_size: Some(ingested.chunk_size),
        chunk_hashes: ingested.chunk_hashes.clone(),
        target: None,
    };

    let limits = ObjectClosureLimits::default();
    let guard = authority.acquire_exclusive_guard(true)?;
    let cas = authority.cas_store()?;
    let manifest_hash = cas.store_object(&json!({
        "kind": ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
        "schema": ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA,
        "entries": [serde_json::to_value(&entry)?],
        "entry_count": 1,
        "total_bytes": ingested.size,
    }))?;
    let declaration = ProductDeclaration {
        name: "runtime".to_owned(),
        source: ryeos_state::external_content::products::ProductSource::RetainedProject {},
        path: "products/runtime".to_owned(),
        shape: ProductShape::Tree,
        storage: ProductStorage::LargeContent,
        required: true,
        bounds: ProductBounds {
            maximum_entries: 16,
            maximum_depth: 4,
            maximum_file_bytes: 4 * 1024 * 1024,
            maximum_total_bytes: 8 * 1024 * 1024,
        },
        expected_manifest_hash: None,
    };
    let declarations = ProductDeclarations {
        schema: PRODUCT_DECLARATIONS_SCHEMA.to_owned(),
        output_roots: Vec::new(),
        products: vec![declaration.clone()],
    };
    let producer = || ProductProducerAdmission {
        canonical_ref: "graph:test/build".to_owned(),
        effective_definition_digest: "1".repeat(64),
        exact_program_hash: "2".repeat(64),
        producer_project_snapshot_hash: "3".repeat(64),
        launch_authority_digest: "4".repeat(64),
        admitted_parameters_digest: "5".repeat(64),
    };
    let evidence = ProductCaptureEvidence {
        schema: ryeos_state::external_content::products::PRODUCT_CAPTURE_EVIDENCE_SCHEMA,
        owner_principal: owner_principal.to_owned(),
        chain_root_id: PRODUCT_ROOT.to_owned(),
        thread_id: PRODUCT_TERMINAL.to_owned(),
        // Historical coordinates are node testimony; no launch capsule is
        // installed behind them.
        admitted_launch_capsule_hash: "a".repeat(64),
        root_producer: producer(),
        producer: producer(),
        result_project_snapshot_hash: "b".repeat(64),
        workspace_output_capture_hash: None,
        producer_partition_identity: None,
        recipe_binding: "product_recipe".to_owned(),
        recipe_purpose:
            ryeos_state::external_content::products::ProductRecipePurpose::GeneralProductV1,
        recipe_ref: "config:test/products".to_owned(),
        recipe_raw_content_digest: "c".repeat(64),
        declarations_hash: declarations.content_hash()?,
        declarations,
        relationships:
            ryeos_state::external_content::products::composition::ProductRelationships::empty(),
        declaration,
        capture_policy_digest: "d".repeat(64),
        manifest_hash: manifest_hash.clone(),
        manifest_kind: ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND.to_owned(),
        entry_count: 1,
        total_bytes: ingested.size,
    };
    let attestation = evidence.sign_attestation(&signer, lillux::time::iso8601_now())?;
    let witness_hash = publish_product_witness(
        &authority,
        &ProductCaptureCoordinate::from_evidence(&evidence)?,
        &attestation,
        limits,
        &signer,
        &guard,
    )?
    .witness
    .attestation_hash;
    drop(guard);

    let admission_hash = {
        let guard = authority.acquire_shared_guard()?;
        let mut request = ryeos_state::AdmissionRequest::accepted(
            witness_hash.clone(),
            ryeos_state::admission::LOCAL_ADMISSION_POLICY,
        );
        request.limits = limits;
        store
            .with_state_db(|db| {
                ryeos_state::admit_root(db, &request, &signer, identity.verifying_key(), &guard)
            })?
            .attestation_hash
    };
    Ok(Published {
        witness_hash,
        admission_hash,
        manifest_hash,
        file_sha256: ingested.file_sha256,
        size: ingested.size,
        chunk_size: ingested.chunk_size,
        chunk_hashes: ingested.chunk_hashes,
        payload: payload.to_vec(),
    })
}

/// The sidecar HOSTED holds for `file_sha256`, read from its stopped store.
fn read_sidecar(
    state_path: &Path,
    file_sha256: &str,
) -> Result<ryeos_state::large_object_store::LargeObjectSidecar> {
    let store = open_daemon_state(state_path)?;
    let authority = store.pinned_state_authority()?;
    let large = LargeObjectStore::open_under(authority.runtime_directory())?
        .context("hosted node has no large-object store")?;
    large
        .sidecar(file_sha256)?
        .context("hosted node holds no sidecar for the object")
}

/// ORIGIN with a published product.
struct Origin {
    harness: DaemonHarness,
    fixture: FastFixture,
    product: Published,
    _scratch: tempfile::TempDir,
}

/// Start ORIGIN on the standard fixture keys, publish the product while the
/// daemon is stopped (a running daemon owns its store), optionally admit a
/// pulling node, and bring it back up.
async fn start_origin(pulling_node: Option<&Ed25519SigningKey>) -> Result<Origin> {
    let (mut harness, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    harness.kill_daemon().await?;
    if let Some(node) = pulling_node {
        authorize_remote_node(
            &harness.state_path,
            &fixture,
            node,
            &site_of(node),
            PULL_SCOPES,
        )?;
    }
    let scratch = tempfile::tempdir()?;
    let product = publish_large_product(
        &harness.state_path,
        &scratch.path().join("payload"),
        &large_payload(),
        &format!("fp:{}", fixture.user_fp()),
    )?;
    harness.respawn_with(|_| {}).await?;
    Ok(Origin {
        harness,
        fixture,
        product,
        _scratch: scratch,
    })
}

/// ORIGIN plus the node that receives its product.
struct Pair {
    origin: Origin,
    hosted: DaemonHarness,
    hosted_fixture: FastFixture,
}

async fn start_pair() -> Result<Pair> {
    let origin_node = common::fast_fixture::node_signing_key();
    let origin_operator = common::fast_fixture::user_signing_key();
    let origin_site = site_of(&origin_node);
    let second = second_operator_key();
    let (hosted, hosted_fixture) = DaemonHarness::start_fast_with_node_and_user_keys(
        hosted_node_key(),
        hosted_operator_key(),
        |state_path, _, fixture| {
            authorize_remote_node(
                state_path,
                fixture,
                &origin_node,
                &origin_site,
                ORIGIN_NODE_SCOPES,
            )?;
            for operator in [&origin_operator, &second] {
                authorize_remote_principal(state_path, operator, &origin_site, PUSH_SCOPES)?;
                register_hosted_operator(state_path, operator)?;
            }
            Ok(())
        },
        |_| {},
    )
    .await?;
    let origin = start_origin(None).await?;
    install_single_remote(
        &origin.harness.state_path,
        remote_config(
            HOSTED_REMOTE,
            format!("http://{}", hosted.bind),
            &hosted_node_key(),
            &hosted_fixture.site_id(),
        ),
    )?;
    install_single_remote(
        &hosted.state_path,
        remote_config(
            ORIGIN_REMOTE,
            format!("http://{}", origin.harness.bind),
            &origin_node,
            &origin_site,
        ),
    )?;
    common::remote_delegation::store_operator_delegation(
        origin.harness.bind,
        &common::fast_fixture::node_signing_key(),
        &common::fast_fixture::user_signing_key(),
        HOSTED_REMOTE,
        PUSH_SCOPES,
    )
    .await?;
    Ok(Pair {
        origin,
        hosted,
        hosted_fixture,
    })
}

/// A request signer for HOSTED: the operator signs, ORIGIN's node key
/// co-signs as the forwarding authority.
struct HostedClient {
    operator: Ed25519SigningKey,
    origin_node: Ed25519SigningKey,
    origin_site_id: String,
    audience: String,
    base: String,
    http: reqwest::Client,
}

impl HostedClient {
    async fn post(&self, path: &str, body: &Value) -> Result<(reqwest::StatusCode, String)> {
        let body_bytes = serde_json::to_vec(body)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .to_string();
        let nonce = format!("{:016x}", rand::random::<u64>());
        let body_hash = lillux::cas::sha256_hex(&body_bytes);
        let to_sign = format!(
            "ryeos-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{}",
            self.audience
        );
        let content_hash = lillux::cas::sha256_hex(to_sign.as_bytes());
        let signature = self.operator.sign(content_hash.as_bytes());
        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature.as_bytes());
        let key_id = format!("fp:{}", fingerprint(&self.operator));
        let forwarding_key_id = format!("fp:{}", fingerprint(&self.origin_node));
        let forwarded = format!(
            "ryeos-forwarded-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{}\n{key_id}\n{signature_b64}\n{forwarding_key_id}\n{}",
            self.audience, self.origin_site_id
        );
        let forwarded_hash = lillux::cas::sha256_hex(forwarded.as_bytes());
        let forwarding_signature = self.origin_node.sign(forwarded_hash.as_bytes());
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header("x-ryeos-key-id", key_id)
            .header("x-ryeos-timestamp", timestamp)
            .header("x-ryeos-nonce", nonce)
            .header("x-ryeos-signature", signature_b64)
            .header("x-ryeos-forwarding-key-id", forwarding_key_id)
            .header("x-ryeos-forwarding-site-id", &self.origin_site_id)
            .header(
                "x-ryeos-forwarding-signature",
                base64::engine::general_purpose::STANDARD.encode(forwarding_signature.as_bytes()),
            )
            .body(body_bytes)
            .send()
            .await?;
        let status = response.status();
        Ok((status, response.text().await?))
    }

    /// POST and require success, returning the parsed body.
    async fn post_ok(&self, path: &str, body: &Value) -> Result<Value> {
        let (status, text) = self.post(path, body).await?;
        ensure!(status.is_success(), "{path} returned {status}: {text}");
        serde_json::from_str(&text).with_context(|| format!("{path} returned non-JSON: {text}"))
    }
}

impl Pair {
    fn client(&self, operator: Ed25519SigningKey) -> HostedClient {
        HostedClient {
            operator,
            origin_node: common::fast_fixture::node_signing_key(),
            origin_site_id: self.origin.fixture.site_id(),
            audience: format!("fp:{}", self.hosted_fixture.node_fp()),
            base: format!("http://{}", self.hosted.bind),
            http: reqwest::Client::new(),
        }
    }

    fn origin_operator_client(&self) -> HostedClient {
        self.client(common::fast_fixture::user_signing_key())
    }

    /// The origin admission record for the witness, as the origin serves it.
    async fn admission_record(&self) -> Result<Value> {
        let product = &self.origin.product;
        let (status, body) = self
            .origin
            .harness
            .post_json(
                "/admission/attestations-for-subject",
                json!({
                    "subject_hash": product.witness_hash,
                    "policy": ryeos_state::admission::LOCAL_ADMISSION_POLICY,
                }),
            )
            .await?;
        ensure!(
            status.is_success(),
            "origin attestations-for-subject returned {status}: {body}"
        );
        body["attestations"]
            .as_array()
            .context("origin returned no attestation list")?
            .iter()
            .find(|record| record["attestation_hash"] == product.admission_hash)
            .cloned()
            .context("origin does not list its own admission of the witness")
    }

    /// Canonical objects of the product closure, read from ORIGIN by its
    /// operator through the unscoped read.
    async fn origin_objects(&self, hashes: &[String]) -> Result<Vec<Value>> {
        let (status, body) = self
            .origin
            .harness
            .post_json(
                "/objects/get-any",
                json!({"object_hashes": hashes, "blob_hashes": []}),
            )
            .await?;
        ensure!(
            status.is_success(),
            "origin objects/get-any returned {status}: {body}"
        );
        let entries = body["entries"]
            .as_array()
            .context("origin objects/get returned no entries")?;
        let mut objects = Vec::with_capacity(entries.len());
        for entry in entries {
            ensure!(
                entry["kind"] == "object",
                "origin does not hold object {}",
                entry["hash"]
            );
            objects.push(entry["value"].clone());
        }
        Ok(objects)
    }

    fn offer_body(&self, record: &Value, objects: Vec<Value>, staging_id: Option<&str>) -> Value {
        let product = &self.origin.product;
        let mut body = json!({
            "witness_hash": product.witness_hash,
            "origin_admission_hash": product.admission_hash,
            "maximum_bytes": MAXIMUM_BYTES,
            "origin_admission": record,
            "objects": objects,
        });
        if let Some(staging_id) = staging_id {
            body["staging_id"] = json!(staging_id);
        }
        body
    }

    /// Offer the whole canonical closure, answering each `missing_objects`
    /// list from ORIGIN until none remains. Returns the staging capability
    /// and the last offer answer.
    async fn offer_closure(
        &self,
        client: &HostedClient,
        record: &Value,
    ) -> Result<(String, Value)> {
        let mut wanted = vec![self.origin.product.witness_hash.clone()];
        let mut staging_id: Option<String> = None;
        for _ in 0..16 {
            let objects = self.origin_objects(&wanted).await?;
            let answer = client
                .post_ok(
                    "/external-content/product-offer",
                    &self.offer_body(record, objects, staging_id.as_deref()),
                )
                .await?;
            staging_id = Some(
                answer["staging_id"]
                    .as_str()
                    .context("offer answered without a staging capability")?
                    .to_owned(),
            );
            let missing = answer["missing_objects"]
                .as_array()
                .context("offer answered without a missing list")?;
            if missing.is_empty() {
                return Ok((staging_id.context("staging capability")?, answer));
            }
            wanted = missing
                .iter()
                .map(|hash| hash.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .context("offer listed a non-string hash")?;
        }
        bail!("hosted node still lacks closure objects after 16 offers")
    }

    /// Re-offer with no new objects to read HOSTED's progress.
    async fn offer_progress(
        &self,
        client: &HostedClient,
        record: &Value,
        staging_id: &str,
    ) -> Result<Value> {
        client
            .post_ok(
                "/external-content/product-offer",
                &self.offer_body(record, Vec::new(), Some(staging_id)),
            )
            .await
    }

    fn stage_body(&self, staging_id: &str, offset: usize, data: &[u8]) -> Value {
        let product = &self.origin.product;
        json!({
            "staging_id": staging_id,
            "namespace": "large_object",
            "hash": product.file_sha256,
            "total_size": product.size,
            "offset": offset,
            "data": base64::engine::general_purpose::STANDARD.encode(data),
            "manifest_hash": product.manifest_hash,
        })
    }

    /// Stage the wire chunks covering `from..to` of the payload and return the
    /// last answer. `from` is a wire-chunk boundary.
    async fn send_range(
        &self,
        client: &HostedClient,
        staging_id: &str,
        from: usize,
        to: usize,
    ) -> Result<Value> {
        let payload = &self.origin.product.payload;
        let mut offset = from;
        let mut last = Value::Null;
        while offset < to {
            let end = (offset + WIRE_CHUNK_BYTES).min(to);
            last = client
                .post_ok(
                    "/objects/stage-chunk",
                    &self.stage_body(staging_id, offset, &payload[offset..end]),
                )
                .await?;
            offset = end;
        }
        Ok(last)
    }

    async fn accept(
        &self,
        client: &HostedClient,
        staging_id: &str,
    ) -> Result<(reqwest::StatusCode, String)> {
        let product = &self.origin.product;
        client
            .post(
                "/external-content/product-accept",
                &json!({
                    "staging_id": staging_id,
                    "witness_hash": product.witness_hash,
                    "origin_admission_hash": product.admission_hash,
                    "maximum_bytes": MAXIMUM_BYTES,
                }),
            )
            .await
    }

    /// Run `service:external-content/push-product` on ORIGIN and return its
    /// result.
    async fn push(&self) -> Result<Value> {
        let product = &self.origin.product;
        let (status, body) = self
            .origin
            .harness
            .post_execute(
                "service:external-content/push-product",
                ".",
                json!({
                    "remote": HOSTED_REMOTE,
                    "witness_hash": product.witness_hash,
                    "origin_admission_hash": product.admission_hash,
                    "maximum_bytes": MAXIMUM_BYTES,
                }),
            )
            .await?;
        ensure!(
            status.is_success(),
            "push-product returned {status}: {body}"
        );
        body.get("result")
            .cloned()
            .with_context(|| format!("push-product response had no result: {body}"))
    }
}

/// The product's file as a node's operator reads it through the unscoped
/// `objects/get-any`, reassembled from wire chunks.
async fn read_resident_file(node: &DaemonHarness, product: &Published) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let (status, body) = node
            .post_json(
                "/objects/get-any",
                json!({
                    "object_hashes": [],
                    "blob_hashes": [],
                    "large_object_chunk": {
                        "hash": product.file_sha256,
                        "offset": bytes.len(),
                        "length": WIRE_CHUNK_BYTES,
                    },
                }),
            )
            .await?;
        ensure!(
            status.is_success(),
            "large-object read returned {status}: {body}"
        );
        let chunk = &body["large_object_chunk"];
        ensure!(
            chunk["kind"] == "large_object_chunk",
            "node does not hold the large object: {chunk}"
        );
        bytes.extend(
            base64::engine::general_purpose::STANDARD
                .decode(chunk["data"].as_str().context("chunk carries no data")?)?,
        );
        if chunk["eof"] == true {
            return Ok(bytes);
        }
    }
}

async fn assert_resident_and_exact(node: &DaemonHarness, product: &Published) -> Result<()> {
    let bytes = read_resident_file(node, product).await?;
    assert_eq!(u64::try_from(bytes.len())?, product.size);
    assert_eq!(lillux::sha256_hex(&bytes), product.file_sha256);
    assert!(
        bytes == product.payload,
        "resident bytes differ from the origin file"
    );
    Ok(())
}

fn assert_sidecar_is_the_manifest_trail(
    sidecar: &ryeos_state::large_object_store::LargeObjectSidecar,
    product: &Published,
) {
    assert_eq!(sidecar.file_sha256, product.file_sha256);
    assert_eq!(sidecar.size, product.size);
    assert_eq!(sidecar.chunk_size, product.chunk_size);
    assert_eq!(sidecar.chunk_hashes, product.chunk_hashes);
}

fn assert_refused(status: reqwest::StatusCode, text: &str, needle: &str, what: &str) {
    assert!(
        !status.is_success() && text.contains(needle),
        "{what}: expected a refusal containing {needle:?}, got {status}: {text}"
    );
}

fn assert_hash(value: &Value, what: &str) -> String {
    let hash = value.as_str().unwrap_or_default();
    assert!(
        lillux::valid_hash(hash) && !hash.bytes().any(|byte| byte.is_ascii_uppercase()),
        "{what} is not a canonical hash: {value}"
    );
    hash.to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn push_crosses_and_lands_resident_with_the_manifest_sidecar() -> Result<()> {
    let mut pair = start_pair().await?;
    let outcome = pair.push().await?;
    assert_hash(&outcome["acceptance_hash"], "acceptance_hash");
    assert_eq!(outcome["reused_existing"], false);
    assert_eq!(outcome["large_objects_pushed"], 1);
    assert_eq!(outcome["bytes_pushed"], pair.origin.product.size);
    assert_eq!(outcome["manifest_hash"], pair.origin.product.manifest_hash);
    assert_eq!(outcome["witness_hash"], pair.origin.product.witness_hash);

    assert_resident_and_exact(&pair.hosted, &pair.origin.product).await?;
    pair.hosted.kill_daemon().await?;
    let sidecar = read_sidecar(&pair.hosted.state_path, &pair.origin.product.file_sha256)?;
    assert_sidecar_is_the_manifest_trail(&sidecar, &pair.origin.product);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_transfer_resumes_from_the_staged_bytes() -> Result<()> {
    let pair = start_pair().await?;
    let product = &pair.origin.product;
    let client = pair.origin_operator_client();
    let record = pair.admission_record().await?;

    let (staging_id, first) = pair.offer_closure(&client, &record).await?;
    let large = &first["large_objects"][0];
    assert_eq!(large["file_sha256"], product.file_sha256);
    assert_eq!(large["size"], product.size);
    assert_eq!(large["chunk_size"], product.chunk_size);
    assert_eq!(large["staged_bytes"], 0);
    assert_eq!(large["resident"], false);
    assert_eq!(first["ready"], false);

    let sent = 3 * WIRE_CHUNK_BYTES;
    let partial = pair.send_range(&client, &staging_id, 0, sent).await?;
    assert_eq!(partial["staged_bytes"], sent);
    assert_eq!(partial["complete"], false);

    let resumed = pair.offer_progress(&client, &record, &staging_id).await?;
    assert_eq!(resumed["staging_id"], staging_id.as_str());
    assert_eq!(resumed["large_objects"][0]["staged_bytes"], sent);
    assert_eq!(resumed["large_objects"][0]["resident"], false);
    assert_eq!(resumed["ready"], false);

    let finished = pair
        .send_range(&client, &staging_id, sent, product.payload.len())
        .await?;
    assert_eq!(finished["complete"], true);
    assert_eq!(finished["staged_bytes"], product.size);
    let ready = pair.offer_progress(&client, &record, &staging_id).await?;
    assert_eq!(ready["large_objects"][0]["resident"], true);
    assert_eq!(ready["ready"], true);

    let (status, text) = pair.accept(&client, &staging_id).await?;
    ensure!(status.is_success(), "accept returned {status}: {text}");
    let accepted: Value = serde_json::from_str(&text)?;
    let acceptance = assert_hash(&accepted["acceptance_hash"], "acceptance_hash");
    assert_eq!(accepted["reused_existing"], false);
    assert_resident_and_exact(&pair.hosted, product).await?;

    // The origin's own push of the same product finds everything resident and
    // arrives at the acceptance the manual drive recorded.
    let pushed = pair.push().await?;
    assert_eq!(pushed["acceptance_hash"], acceptance.as_str());
    assert_eq!(pushed["reused_existing"], true);
    assert_eq!(pushed["bytes_pushed"], 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_accept_returns_the_recorded_acceptance() -> Result<()> {
    let pair = start_pair().await?;
    let outcome = pair.push().await?;
    let acceptance = assert_hash(&outcome["acceptance_hash"], "acceptance_hash");
    let staging_id = outcome["staging_id"]
        .as_str()
        .context("push outcome carries no staging capability")?
        .to_owned();

    let client = pair.origin_operator_client();
    let (status, text) = pair.accept(&client, &staging_id).await?;
    ensure!(
        status.is_success(),
        "second accept returned {status}: {text}"
    );
    let again: Value = serde_json::from_str(&text)?;
    assert_eq!(again["acceptance_hash"], acceptance.as_str());
    assert_eq!(again["reused_existing"], true);
    assert_eq!(again["witness_hash"], pair.origin.product.witness_hash);
    assert_eq!(again["manifest_hash"], pair.origin.product.manifest_hash);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_refuses_forged_misowned_and_incomplete_offers() -> Result<()> {
    let pair = start_pair().await?;
    let product = &pair.origin.product;
    let client = pair.origin_operator_client();
    let record = pair.admission_record().await?;

    // An admission signed by a key that is not the pinned origin key is
    // refused before anything is stored.
    {
        let scratch = tempfile::tempdir()?;
        let rogue = NodeIdentity::create(&scratch.path().join("rogue.pem"))?;
        let rogue_signer = NodeIdentitySigner::from_identity(&rogue);
        let forged = ryeos_state::Attestation::unsigned(
            product.witness_hash.clone(),
            "accepted".to_owned(),
            ryeos_state::admission::LOCAL_ADMISSION_POLICY.to_owned(),
            record["issued_at"]
                .as_str()
                .context("admission record has no issued_at")?
                .to_owned(),
            None,
            record["attestation"]["evidence"].clone(),
        )
        .sign(&rogue_signer)?
        .to_value();
        let forged_hash = lillux::sha256_hex(lillux::canonical_json(&forged)?.as_bytes());
        let mut forged_record = record.clone();
        forged_record["attestation_hash"] = json!(forged_hash);
        forged_record["issuer"] = forged["issuer"].clone();
        forged_record["attestation"] = forged;
        let mut body = pair.offer_body(&forged_record, Vec::new(), None);
        body["origin_admission_hash"] = json!(forged_hash);
        let (status, text) = client
            .post("/external-content/product-offer", &body)
            .await?;
        assert_refused(
            status,
            &text,
            "remote admission attestation issuer mismatch",
            "admission signed by an unpinned key",
        );
        assert_refused(
            status,
            &text,
            "origin_admission_unverified",
            "admission signed by an unpinned key: its code",
        );
    }

    // The honest offer opens the stage the remaining refusals address.
    let (staging_id, _) = pair.offer_closure(&client, &record).await?;

    // A chunk past the staged length is refused with the expected offset.
    let out_of_order = 2 * WIRE_CHUNK_BYTES;
    let (status, text) = client
        .post(
            "/objects/stage-chunk",
            &pair.stage_body(
                &staging_id,
                out_of_order,
                &product.payload[out_of_order..out_of_order + WIRE_CHUNK_BYTES],
            ),
        )
        .await?;
    assert_refused(
        status,
        &text,
        "large-object chunk is out of order",
        "chunk past the staged length",
    );
    assert_refused(
        status,
        &text,
        "large_object_chunk_out_of_order",
        "chunk past the staged length: its code",
    );
    assert!(
        !text.contains(&format!("got {out_of_order}")),
        "the offsets belong in the node log, not the answer: {text}"
    );

    // A manifest the stage does not protect is refused.
    let mut unprotected = pair.stage_body(&staging_id, 0, &product.payload[..WIRE_CHUNK_BYTES]);
    unprotected["manifest_hash"] = json!("a".repeat(64));
    let (status, text) = client.post("/objects/stage-chunk", &unprotected).await?;
    assert_refused(
        status,
        &text,
        "was not uploaded under this staging capability",
        "manifest the stage does not protect",
    );
    assert_refused(
        status,
        &text,
        "publication_root_not_staged",
        "manifest the stage does not protect: its code",
    );

    // Another principal cannot reopen the stage.
    let stranger = pair.client(second_operator_key());
    let (status, text) = stranger
        .post(
            "/objects/stage-chunk",
            &pair.stage_body(&staging_id, 0, &product.payload[..WIRE_CHUNK_BYTES]),
        )
        .await?;
    assert_refused(
        status,
        &text,
        "durable CAS upload capability belongs to another principal",
        "stage reopened by a different owner",
    );
    assert_refused(
        status,
        &text,
        "upload_capability_other_principal",
        "stage reopened by a different owner: its code",
    );

    // Accepting while the large object is still absent is refused.
    let (status, text) = pair.accept(&client, &staging_id).await?;
    assert_refused(status, &text, "is absent", "accept before the large object");

    // A tampered chunk is refused where the sidecar chunk completes, and the
    // staged bytes are cut back so the sender restarts at its first byte.
    let last_start = (product.payload.len() / WIRE_CHUNK_BYTES) * WIRE_CHUNK_BYTES;
    pair.send_range(&client, &staging_id, 0, last_start).await?;
    let mut tampered = product.payload[last_start..].to_vec();
    tampered[0] ^= 0x01;
    let (status, text) = client
        .post(
            "/objects/stage-chunk",
            &pair.stage_body(&staging_id, last_start, &tampered),
        )
        .await?;
    assert_refused(
        status,
        &text,
        "a chunk of the large object failed its hash",
        "tampered chunk",
    );
    assert_refused(
        status,
        &text,
        "large_object_chunk_hash_mismatch",
        "tampered chunk: its code",
    );
    let after = pair.offer_progress(&client, &record, &staging_id).await?;
    assert_eq!(after["large_objects"][0]["staged_bytes"], 0);
    assert_eq!(after["large_objects"][0]["resident"], false);

    // The honest bytes then complete and are accepted.
    let finished = pair
        .send_range(&client, &staging_id, 0, product.payload.len())
        .await?;
    assert_eq!(finished["complete"], true);
    let (status, text) = pair.accept(&client, &staging_id).await?;
    ensure!(
        status.is_success(),
        "honest accept returned {status}: {text}"
    );

    // A different remote operator may offer the same product, but the witness
    // belongs to ORIGIN's operator, so its acceptance is refused.
    let (other_stage, _) = pair.offer_closure(&stranger, &record).await?;
    assert_ne!(other_stage, staging_id);
    let (status, text) = pair.accept(&stranger, &other_stage).await?;
    assert_refused(
        status,
        &text,
        "same configured operator",
        "offer from a different operator principal",
    );
    assert_refused(
        status,
        &text,
        "product_transfer_other_operator",
        "offer from a different operator principal: its code",
    );
    Ok(())
}

/// Pull form. HOSTED's counterpart is a node whose local operator is ORIGIN's
/// operator, since a pulled acceptance is owned by the local configured
/// operator.
/// POST to `origin` signed by the pulling node's key.
async fn post_as_puller(
    origin: &Origin,
    key: &Ed25519SigningKey,
    path: &str,
    body: Value,
) -> Result<(reqwest::StatusCode, String)> {
    let bytes = serde_json::to_vec(&body)?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{path}", origin.harness.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        key,
        &common::fast_fixture::node_signing_key(),
        "POST",
        path,
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    Ok((status, response.text().await?))
}

/// The pulling node reads the product under its admission, and nothing else:
/// the origin's other objects (here its own admission record, which exists on
/// the node but is outside the witness closure) are refused exactly as a hash
/// that does not exist is, and `has` reports them absent.
#[tokio::test(flavor = "multi_thread")]
async fn a_pulling_node_reads_an_admitted_product_and_nothing_else() -> Result<()> {
    let puller_key = puller_node_key();
    let origin = start_origin(Some(&puller_key)).await?;
    let product = &origin.product;
    let root = json!({"kind": "admitted_subject", "subject_hash": product.witness_hash});

    // Under the admission the witness closure and the large object read.
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/closure/get",
        json!({
            "root": root,
            "roots": [product.witness_hash],
            "allow_untransported_large_objects": true,
        }),
    )
    .await?;
    ensure!(
        status.is_success(),
        "closure get under the admission: {status} {text}"
    );
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/get",
        json!({
            "root": root,
            "object_hashes": [],
            "blob_hashes": [],
            "large_object_chunk": {"hash": product.file_sha256, "offset": 0, "length": 1024},
        }),
    )
    .await?;
    ensure!(
        status.is_success(),
        "large-object read under the admission: {status} {text}"
    );
    assert!(text.contains("large_object_chunk"), "{text}");

    // A hash outside the witness closure is refused whether or not it exists.
    let absent = "ef".repeat(32);
    let (status_exists, text_exists) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/get",
        json!({"root": root, "object_hashes": [product.admission_hash], "blob_hashes": []}),
    )
    .await?;
    let (status_absent, text_absent) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/get",
        json!({"root": root, "object_hashes": [absent], "blob_hashes": []}),
    )
    .await?;
    assert_eq!(
        status_exists,
        reqwest::StatusCode::FORBIDDEN,
        "{text_exists}"
    );
    assert_eq!(
        status_absent,
        reqwest::StatusCode::FORBIDDEN,
        "{text_absent}"
    );
    assert!(text_exists.contains("object_not_in_scope"), "{text_exists}");
    assert_eq!(
        text_exists.replace(&product.admission_hash, "H"),
        text_absent.replace(&absent, "H"),
        "an existing out-of-scope hash must answer exactly like an absent one"
    );

    // A rootless read, and a closure rooted outside the admission, are refused.
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/get",
        json!({"object_hashes": [product.witness_hash], "blob_hashes": []}),
    )
    .await?;
    assert!(
        status == reqwest::StatusCode::FORBIDDEN && text.contains("object_not_in_scope"),
        "rootless get: {status} {text}"
    );
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/closure/get",
        json!({"root": root, "roots": [product.admission_hash]}),
    )
    .await?;
    assert!(
        status == reqwest::StatusCode::FORBIDDEN && text.contains("object_not_in_scope"),
        "closure rooted outside the admission: {status} {text}"
    );

    // Presence is answered only inside the root.
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/has",
        json!({
            "root": root,
            "object_hashes": [product.witness_hash, product.admission_hash],
            "blob_hashes": [],
        }),
    )
    .await?;
    ensure!(
        status.is_success(),
        "has under the admission: {status} {text}"
    );
    let has: Value = serde_json::from_str(&text)?;
    assert_eq!(has["found_object_hashes"], json!([product.witness_hash]));
    assert_eq!(
        has["missing_object_hashes"],
        json!([product.admission_hash])
    );

    // The pulling node holds the object-read capabilities but not the
    // operator: the unscoped read is refused.
    let (status, text) = post_as_puller(
        &origin,
        &puller_key,
        "/objects/get-any",
        json!({"object_hashes": [product.witness_hash], "blob_hashes": []}),
    )
    .await?;
    assert!(
        !status.is_success(),
        "get-any by a pulling node: {status} {text}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn receive_product_pulls_the_large_object() -> Result<()> {
    let puller_key = puller_node_key();
    let origin = start_origin(Some(&puller_key)).await?;
    let (puller, _puller_fixture) =
        DaemonHarness::start_fast_with_node_key(puller_key.clone(), |_, _, _| Ok(()), |_| {})
            .await?;
    install_single_remote(
        &puller.state_path,
        remote_config(
            ORIGIN_REMOTE,
            format!("http://{}", origin.harness.bind),
            &common::fast_fixture::node_signing_key(),
            &origin.fixture.site_id(),
        ),
    )?;
    let product = &origin.product;
    let (status, body) = puller
        .post_execute(
            "service:external-content/receive-product",
            ".",
            json!({
                "remote": ORIGIN_REMOTE,
                "witness_hash": product.witness_hash,
                "origin_admission_hash": product.admission_hash,
                "maximum_bytes": MAXIMUM_BYTES,
            }),
        )
        .await?;
    ensure!(
        status.is_success(),
        "receive-product returned {status}: {body}"
    );
    let received = &body["result"];
    assert_hash(&received["acceptance_hash"], "acceptance_hash");
    assert_eq!(received["reused_existing"], false);
    assert_eq!(received["witness_hash"], product.witness_hash);
    assert_eq!(received["manifest_hash"], product.manifest_hash);
    assert_resident_and_exact(&puller, product).await?;
    Ok(())
}

// ── Wiring HOSTED by delegated offline operations, without a shell ───────
//
// HOSTED starts knowing only ORIGIN's operator, granted by HOSTED's local
// operator the exact offline scopes for the wiring. Its signed maintenance
// policy delegates the wiring operations. ORIGIN's operator then signs, from
// HOSTED's reported facts, a pin of ORIGIN's descriptor and the grants the
// push needs; each is delivered to HOSTED's inbox (the platform channel) and
// applied at the next start. Then ORIGIN pushes, with no grant or remote ever
// written on HOSTED by hand.

const WIRING_SCOPES: &[&str] = &[
    "ryeos.offline.node.authorize-client",
    "ryeos.offline.node.remote.pin",
];

/// Republish HOSTED's maintenance member delegating the wiring operations,
/// through the local operator's own offline path on the stopped node.
fn delegate_wiring(state_path: &Path) -> Result<()> {
    let path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/policies/maintenance.yaml");
    let signed = std::fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    let mut body: serde_yaml::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&signed))?;
    let mapping = body
        .as_mapping_mut()
        .context("maintenance policy is a mapping")?;
    for path_owned in ["category", "section"] {
        mapping.remove(path_owned);
    }
    mapping.insert(
        "remote_offline_operations".into(),
        serde_yaml::to_value([
            "node.external-execution.compose",
            "node.authorize-client",
            "node.remote.pin",
            "node.bundle.replace",
        ])?,
    );
    let policy = serde_yaml::to_string(&body)?.into_bytes();
    let pinned = ryeos_node::offline_operation::handlers::prospective_policy_apply_digest(
        state_path,
        "maintenance",
        &policy,
    )?;
    // The test plays the operator's command-line tool, which holds the key.
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf())
            .operator_signing_key_path(),
    )?;
    ryeos_node::offline_operation::apply_local(
        state_path,
        &ryeos_node::offline_operation::BareHost,
        &operator,
        ryeos_node::offline_operation::LocalDraft {
            operation: "node.policy-apply".to_owned(),
            arguments: json!({ "section": "maintenance" }),
            inputs: std::collections::BTreeMap::from([("policy".to_owned(), policy)]),
            expected_result: std::collections::BTreeMap::from([(
                "policy_generation".to_owned(),
                pinned,
            )]),
        },
    )?;
    Ok(())
}

/// ORIGIN's descriptor, as `ryeos remote-descriptor` exports it: version 3,
/// signed by the node key it pins.
fn origin_descriptor(origin_state: &Path, url: &str) -> Result<Vec<u8>> {
    let node = common::fast_fixture::node_signing_key();
    let fingerprint = fingerprint(&node);
    let vault = lillux::vault::read_public_key(
        &origin_state
            .join(ryeos_engine::AI_DIR)
            .join("node/vault/public_key.pem"),
    )?
    .fingerprint();
    let descriptor = ryeos_api::remote::config::RemoteDescriptor {
        version: 3,
        name: ORIGIN_REMOTE.to_owned(),
        url: Some(url.to_owned()),
        site_id: format!("site:{fingerprint}"),
        vault_fingerprint: ryeos_api::remote::descriptor::tagged_vault_fingerprint(&vault),
        node: ryeos_api::remote::config::RemoteDescriptorNode {
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(node.public_key().raw_bytes())
            ),
            fingerprint,
        },
        ingest_ignore: Some(ryeos_app::ignore::IgnoreConfig { patterns: vec![] }),
        capabilities: Vec::new(),
        admission: None,
        provider: None,
        issued_at: 1,
        protocol_versions: vec![2],
        serves: vec![],
    };
    Ok(descriptor.render_signed(&node)?.into_bytes())
}

/// Sign `operation` as ORIGIN's operator against the stopped HOSTED's facts
/// and current grant, and put it in HOSTED's inbox with its inputs, as the
/// platform delivery does.
fn deliver_to_inbox(
    hosted_state: &Path,
    operation: &str,
    arguments: Value,
    inputs: &[(&str, Vec<u8>)],
) -> Result<String> {
    let operator = common::fast_fixture::user_signing_key();
    let facts = ryeos_node::offline_operation::read_facts(hosted_state)?;
    let spec = ryeos_node::offline_operation::table::lookup(operation).context("operation")?;
    let pins = ryeos_node::offline_operation::facts::MANDATORY_FACTS
        .iter()
        .chain(spec.preconditions)
        .map(|fact| ((*fact).to_owned(), facts[*fact].clone()))
        .collect();
    let grant = std::fs::read(
        authorized_keys_dir(hosted_state).join(format!("{}.toml", fingerprint(&operator))),
    )?;
    let delivery = ryeos_node::offline_operation::sign::sign_request_now(
        ryeos_node::offline_operation::sign::SignDraft {
            node_fingerprint: fingerprint(&hosted_node_key()),
            operation: operation.to_owned(),
            arguments,
            inputs: inputs
                .iter()
                .map(|(slot, bytes)| ((*slot).to_owned(), bytes.clone()))
                .collect(),
            expected_result: Default::default(),
            pins,
            limits: ryeos_node::offline_operation::limits::read(hosted_state)?
                .context("the hosted node records offline limits")?,
            lifetime_minutes: None,
            grant: ryeos_node::offline_operation::sign::SignerGrant {
                grant_digest: lillux::sha256_hex(&grant),
                origin_site_id: Some(site_of(&common::fast_fixture::node_signing_key())),
            },
        },
        &operator,
    )?;
    let inbox = hosted_state
        .join(ryeos_engine::AI_DIR)
        .join("state/offline-operations/inbox");
    std::fs::create_dir_all(&inbox)?;
    for (digest, bytes) in delivery.input_bytes()? {
        std::fs::write(inbox.join(format!("{digest}.input")), bytes)?;
    }
    let bytes = delivery.request.to_bytes()?;
    std::fs::write(
        inbox.join(format!("{}.json", lillux::sha256_hex(&bytes))),
        &bytes,
    )?;
    delivery.request.digest()
}

/// Restart HOSTED so its startup applies the inbox, then stop it again, and
/// return the request digests in its ledger.
/// The refusal receipts the node wrote, for a failure message.
fn refusal_receipts(state_path: &Path) -> String {
    fn walk(dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.to_string_lossy().ends_with(".refusal.json") {
                out.push(std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    let mut out = Vec::new();
    walk(&state_path.join(ryeos_engine::AI_DIR), &mut out);
    walk(&state_path.join("state"), &mut out);
    out.join("\n")
}

async fn apply_at_restart(hosted: &mut DaemonHarness) -> Result<Vec<String>> {
    hosted.respawn_with(|_| {}).await?;
    hosted.kill_daemon().await?;
    let ledger = ryeos_node::offline_operation::read_ledger(&hosted.state_path)?;
    Ok(ledger.request_digests.into_iter().collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hosted_node_wired_by_delegated_offline_operations_takes_a_push() -> Result<()> {
    let origin_node = common::fast_fixture::node_signing_key();
    let origin_operator = common::fast_fixture::user_signing_key();
    let origin_site = site_of(&origin_node);
    let (mut hosted, hosted_fixture) = DaemonHarness::start_fast_with_node_and_user_keys(
        hosted_node_key(),
        hosted_operator_key(),
        |state_path, _, _| {
            // A delegated signer passes on only what it holds: the wiring
            // operations plus every scope it grants.
            let held: Vec<&str> = WIRING_SCOPES
                .iter()
                .chain(ORIGIN_NODE_SCOPES)
                .chain(PUSH_SCOPES)
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            register_hosted_operator(state_path, &origin_operator)?;
            authorize_remote_principal(state_path, &origin_operator, &origin_site, &held)
        },
        |_| {},
    )
    .await?;
    hosted.kill_daemon().await?;
    delegate_wiring(&hosted.state_path)?;

    let origin = start_origin(None).await?;
    let origin_url = format!("http://{}", origin.harness.bind);
    let encode = |key: &Ed25519SigningKey| {
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    };

    // 1. Pin ORIGIN from its descriptor, without HOSTED contacting it.
    let pin = deliver_to_inbox(
        &hosted.state_path,
        "node.remote.pin",
        json!({ "name": ORIGIN_REMOTE }),
        &[(
            "descriptor",
            origin_descriptor(&origin.harness.state_path, &origin_url)?,
        )],
    )?;
    assert!(apply_at_restart(&mut hosted).await?.contains(&pin));
    let remotes = ryeos_api::remote::config::load_remotes(&hosted.state_path)?;
    assert_eq!(remotes[ORIGIN_REMOTE].site_id, origin_site);

    // 2. Grant ORIGIN's node the push and forwarding scopes.
    let node_grant = deliver_to_inbox(
        &hosted.state_path,
        "node.authorize-client",
        json!({
            "public_key": encode(&origin_node),
            "scopes": ORIGIN_NODE_SCOPES,
            "label": "origin node",
            "class": "remote_node",
            "origin_site_id": origin_site,
            "lifetime_secs": 86_400,
        }),
        &[],
    )?;
    let applied = apply_at_restart(&mut hosted).await?;
    assert!(
        applied.contains(&node_grant),
        "refusals: {} / pass-on judged directly: {:?}",
        refusal_receipts(&hosted.state_path),
        {
            let node = ryeos_node_runtime::identity::NodeIdentity::load(
                &hosted
                    .state_path
                    .join(ryeos_engine::AI_DIR)
                    .join("node/identity/private_key.pem"),
            )?;
            ryeos_node_runtime::offline_admission::offline_pass_on_conditions(
                &hosted.state_path,
                &hosted
                    .state_path
                    .join(ryeos_engine::AI_DIR)
                    .join("node/auth/authorized_keys"),
                &node,
                lillux::time::unix_secs_now(),
                &lillux::signature::compute_fingerprint(&origin_operator.public_key()),
                &ORIGIN_NODE_SCOPES
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            )
        }
    );

    // 3. Add the push scopes to ORIGIN's operator's own grant.
    let operator_grant = deliver_to_inbox(
        &hosted.state_path,
        "node.authorize-client",
        json!({
            "public_key": encode(&origin_operator),
            "scopes": PUSH_SCOPES,
            "label": "origin operator",
            "class": "remote_principal",
            "origin_site_id": origin_site,
            "merge_scopes": true,
            "lifetime_secs": 86_400,
        }),
        &[],
    )?;
    hosted.respawn_with(|_| {}).await?;
    let ledger = ryeos_node::offline_operation::read_ledger(&hosted.state_path)?;
    assert!(ledger.request_digests.contains(&operator_grant));

    install_single_remote(
        &origin.harness.state_path,
        remote_config(
            HOSTED_REMOTE,
            format!("http://{}", hosted.bind),
            &hosted_node_key(),
            &hosted_fixture.site_id(),
        ),
    )?;
    common::remote_delegation::store_operator_delegation(
        origin.harness.bind,
        &origin_node,
        &origin_operator,
        HOSTED_REMOTE,
        PUSH_SCOPES,
    )
    .await?;
    let pair = Pair {
        origin,
        hosted,
        hosted_fixture,
    };
    let outcome = pair.push().await?;
    assert_eq!(outcome["witness_hash"], pair.origin.product.witness_hash);
    assert_resident_and_exact(&pair.hosted, &pair.origin.product).await?;
    Ok(())
}

// ── The push bound defaults to the declaration ───────────────────────────

/// The declared `maximum_total_bytes` of the product `publish_large_product`
/// captures.
const DECLARED_MAXIMUM_BYTES: u64 = 8 * 1024 * 1024;

#[tokio::test(flavor = "multi_thread")]
async fn push_without_a_bound_takes_the_declared_maximum_after_a_command_admission() -> Result<()> {
    let pair = start_pair().await?;
    let product = &pair.origin.product;
    // Admission through the service `ryeos admission submit` dispatches to:
    // idempotent per subject and policy, so it names the origin admission.
    let (status, body) = pair
        .origin
        .harness
        .post_execute(
            "service:admission/submit",
            ".",
            json!({
                "subject_hash": product.witness_hash,
                "policy": "local-node-v2",
                "claim": "accepted",
            }),
        )
        .await?;
    ensure!(
        status.is_success(),
        "admission/submit returned {status}: {body}"
    );
    assert_eq!(body["result"]["attestation_hash"], product.admission_hash);

    // A bound above the declaration is refused before anything is offered.
    let (status, body) = pair
        .origin
        .harness
        .post_execute(
            "service:external-content/push-product",
            ".",
            json!({
                "remote": HOSTED_REMOTE,
                "witness_hash": product.witness_hash,
                "origin_admission_hash": product.admission_hash,
                "maximum_bytes": DECLARED_MAXIMUM_BYTES + 1,
            }),
        )
        .await?;
    assert_refused(
        status,
        &body.to_string(),
        "product_push_bound_exceeds_declaration",
        "bound above the declaration",
    );

    let (status, body) = pair
        .origin
        .harness
        .post_execute(
            "service:external-content/push-product",
            ".",
            json!({
                "remote": HOSTED_REMOTE,
                "witness_hash": product.witness_hash,
                "origin_admission_hash": product.admission_hash,
            }),
        )
        .await?;
    ensure!(
        status.is_success(),
        "push-product returned {status}: {body}"
    );
    assert_eq!(body["result"]["maximum_bytes"], DECLARED_MAXIMUM_BYTES);
    assert_eq!(body["result"]["witness_hash"], product.witness_hash);
    assert_resident_and_exact(&pair.hosted, product).await?;
    Ok(())
}
