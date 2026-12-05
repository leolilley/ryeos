//! A catalog channel pointer publication for tests: the smallest catalog
//! publication closure (an attestation over a genesis catalog publication of
//! an empty snapshot) in a test node's store, pointers to it signed by a
//! catalog publisher key, and node-countersigned records of those pointers.

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::SigningKey;
use ryeos_app::state::AppState;
use ryeos_app::test_support::TestStateStore;
use ryeos_bundle_publication_contract::{
    BUNDLE_CATALOG_PUBLICATION_KIND, BUNDLE_CATALOG_PUBLICATION_SCHEMA,
    BUNDLE_CATALOG_RELEASE_CLAIM, BUNDLE_CATALOG_SNAPSHOT_KIND, BUNDLE_CATALOG_SNAPSHOT_SCHEMA,
    BUNDLE_PUBLICATION_POLICY, BundleCatalogPublication, BundleCatalogSnapshot,
};
use ryeos_engine::trust::{
    CatalogChannelPointerBody, ChannelPointerCoordinate, PublicationReason, PublicationRecord,
    SignedCatalogChannelPointer, SignerRecord, SignerRole, SignerScope, SignerStatus,
    StoredPublication, TrustStore, publish_record, retire_publication, store_channel_pointer,
};
use ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy;

pub(crate) const NAMESPACE: &str = "official";
pub(crate) const SET: &str = "core-set";
pub(crate) const CHANNEL: &str = "stable";

/// The catalog publisher the tests' node policy would name.
pub(crate) fn catalog_publisher() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

/// A publisher the node trusts that is not the catalog publisher.
pub(crate) fn other_publisher() -> SigningKey {
    SigningKey::from_bytes(&[43; 32])
}

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

pub(crate) fn fingerprint(key: &SigningKey) -> String {
    lillux::crypto::fingerprint(&key.verifying_key())
}

fn signer_record_for_tests(key: &SigningKey, role: SignerRole) -> SignerRecord {
    let scope = match role {
        SignerRole::Operator => SignerScope::operator_default(),
        _ => SignerScope::authoring_default(),
    };
    let mut record = SignerRecord::new(
        &key.verifying_key(),
        "test",
        role,
        scope,
        SignerStatus::Active,
    );
    record.event = "e".repeat(64);
    record
}

/// The hashes of the catalog publication closure in the store.
pub(crate) struct CatalogClosure {
    pub attestation: String,
    pub publication: String,
    pub snapshot: String,
}

/// A test node whose engine trusts the operator and both publishers. The
/// fields drop in order: the application, then the store owner, then the
/// directory.
pub(crate) struct Node {
    pub state: AppState,
    _store_owner: TestStateStore,
    _dir: tempfile::TempDir,
}

impl Node {
    pub(crate) fn new() -> Self {
        ryeos_app::object_contracts::install().expect("install the object contracts");
        let (dir, store_owner, mut state) = crate::test_support::build_test_state();
        let trust = TrustStore::from_registry(
            *state.identity.verifying_key(),
            vec![
                signer_record_for_tests(&operator(), SignerRole::Operator),
                signer_record_for_tests(&catalog_publisher(), SignerRole::Publisher),
                signer_record_for_tests(&other_publisher(), SignerRole::Publisher),
            ],
        )
        .expect("a test trust store")
        .with_succession_chain(&[]);
        state.engine = crate::test_support::empty_engine_with_trust_store(trust);
        state.node_policy = Arc::new(
            (*state.node_policy)
                .clone()
                .with_test_record(Arc::new(PublicationPolicy::as_shipped())),
        );
        Self {
            state,
            _store_owner: store_owner,
            _dir: dir,
        }
    }

    pub(crate) fn store_object(&self, value: &serde_json::Value) -> String {
        crate::published::with_cas(&self.state, |cas| cas.store_object(value)).unwrap()
    }

    pub(crate) fn store_blob(&self, bytes: &[u8]) -> String {
        crate::published::with_cas(&self.state, |cas| cas.store_blob(bytes)).unwrap()
    }

    pub(crate) fn has_object(&self, hash: &str) -> bool {
        crate::published::with_cas(&self.state, |cas| cas.has_object(hash)).unwrap()
    }

    pub(crate) fn has_blob(&self, hash: &str) -> bool {
        crate::published::with_cas(&self.state, |cas| cas.has_blob(hash)).unwrap()
    }

    /// Store an attestation over a genesis publication of an empty snapshot.
    pub(crate) fn store_catalog_closure(&self) -> CatalogClosure {
        let snapshot = BundleCatalogSnapshot {
            schema: BUNDLE_CATALOG_SNAPSHOT_SCHEMA.to_owned(),
            kind: BUNDLE_CATALOG_SNAPSHOT_KIND.to_owned(),
            publisher: format!("fp:{}", fingerprint(&catalog_publisher())),
            bundle_channels: Vec::new(),
            set_channels: Vec::new(),
        };
        let snapshot = self.store_object(&snapshot.to_value().unwrap());
        let publication = BundleCatalogPublication {
            schema: BUNDLE_CATALOG_PUBLICATION_SCHEMA.to_owned(),
            kind: BUNDLE_CATALOG_PUBLICATION_KIND.to_owned(),
            catalog_namespace: NAMESPACE.to_owned(),
            snapshot_hash: snapshot.clone(),
            previous_publication_attestation_hash: None,
            sequence: 0,
        };
        let publication = self.store_object(&publication.to_value().unwrap());
        let signer =
            ryeos_app::state_store::NodeIdentitySigner::from_identity(&self.state.identity);
        let attestation = ryeos_state::objects::Attestation::unsigned(
            publication.clone(),
            BUNDLE_CATALOG_RELEASE_CLAIM.to_owned(),
            BUNDLE_PUBLICATION_POLICY.to_owned(),
            "2026-09-19T00:00:00Z".to_owned(),
            None,
            serde_json::json!({}),
        )
        .sign(&signer)
        .unwrap();
        let attestation = self.store_object(&attestation.to_value());
        CatalogClosure {
            attestation,
            publication,
            snapshot,
        }
    }

    /// A pointer naming `catalog`, signed by `key` at `sequence`.
    pub(crate) fn pointer(
        &self,
        catalog: &CatalogClosure,
        key: &SigningKey,
        sequence: u64,
    ) -> SignedCatalogChannelPointer {
        let coordinate = ChannelPointerCoordinate {
            catalog_publication_attestation_hash: catalog.attestation.clone(),
            catalog_publication_hash: catalog.publication.clone(),
            catalog_snapshot_hash: catalog.snapshot.clone(),
            set_attestation_hash: "4".repeat(64),
            set_hash: "5".repeat(64),
        };
        SignedCatalogChannelPointer::sign(
            CatalogChannelPointerBody::new(
                NAMESPACE,
                SET,
                CHANNEL,
                coordinate,
                sequence,
                &lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 86_400),
            ),
            key,
        )
        .unwrap()
    }

    /// Store `pointer` the way a release node does, returning its hash.
    pub(crate) fn store_pointer(&self, pointer: &SignedCatalogChannelPointer) -> String {
        crate::published::with_cas(&self.state, |cas| store_channel_pointer(cas, pointer)).unwrap()
    }

    /// A record of the pointer `pointer_hash`, with an id of `id_digit`.
    pub(crate) fn pointer_record(&self, id_digit: char, pointer_hash: &str) -> PublicationRecord {
        let now = lillux::time::unix_secs_now();
        PublicationRecord::new_channel_pointer(
            &id_digit.to_string().repeat(32),
            "nonce",
            &fingerprint_of_node(&self.state),
            pointer_hash,
            SET,
            // The record names the key that signs the fixture's pointers.
            &base64::engine::general_purpose::STANDARD
                .encode(catalog_publisher().verifying_key().as_bytes()),
            CHANNEL,
            &lillux::time::iso8601_from_unix_secs(now + 3600),
            &lillux::time::iso8601_from_unix_secs(now),
            1 << 20,
        )
    }

    /// A qualified-product record naming `product` and `testimony`, with an
    /// id of `id_digit`.
    pub(crate) fn qualified_product_record(
        &self,
        id_digit: char,
        product: &str,
        testimony: &str,
    ) -> PublicationRecord {
        let now = lillux::time::unix_secs_now();
        PublicationRecord::new_qualified_product(
            &id_digit.to_string().repeat(32),
            "nonce",
            &fingerprint_of_node(&self.state),
            product,
            testimony,
            "python-runtime",
            &base64::engine::general_purpose::STANDARD
                .encode(catalog_publisher().verifying_key().as_bytes()),
            "runtime_to_qualified_runtime+gnu-python",
            &lillux::time::iso8601_from_unix_secs(now + 3600),
            &lillux::time::iso8601_from_unix_secs(now),
            1 << 20,
        )
    }

    /// Record `record` as the operator would publish it, countersigned.
    pub(crate) fn publish(&self, record: PublicationRecord) -> StoredPublication {
        let signature = record.sign_operator(&operator()).unwrap();
        publish_record(
            &self.state.config.app_root,
            self.state.identity.signing_key(),
            &self.state.engine.trust_store,
            &fingerprint(&operator()),
            record,
            signature,
            90,
            lillux::time::unix_secs_now(),
        )
        .unwrap()
    }

    pub(crate) fn retire(&self, id: &str) {
        retire_publication(
            &self.state.config.app_root,
            self.state.identity.signing_key(),
            id,
            PublicationReason::Operator,
            lillux::time::unix_secs_now(),
        )
        .unwrap();
    }
}

fn fingerprint_of_node(state: &AppState) -> String {
    lillux::crypto::fingerprint(state.identity.verifying_key())
}
