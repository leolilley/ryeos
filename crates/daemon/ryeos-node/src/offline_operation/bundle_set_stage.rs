//! The node-signed staged record of a queued bundle-set update.
//!
//! Submitting a `node.bundle-set.update` request fetches and verifies the set
//! and stores its closure in the node's CAS. Nothing protects those objects
//! from collection by itself, so the request is accompanied by one node-signed
//! record naming exactly the staged catalog and closure ids. The record is
//! evidence, never authority: it is verified by its node signature and by the
//! digest the signed request names, and it is the collection root of the
//! closure it lists. It is removed when the update is applied or withdrawn and
//! kept when a start refuses.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, ensure};
use lillux::crypto::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::bundle_set_update::ExactCoordinate;
use super::contract::{canonical_bytes, decode_signature, digest_of, encode_signature, is_digest};
use super::store::{Read, Store};

/// The record's schema tag. No version suffix: the record is additive and
/// carries no other reader.
pub const STAGE_SCHEMA: &str = "bundle-set-update-stage";

/// Most bytes a staged record may hold.
pub const MAX_STAGE_BYTES: u64 = 16 * 1024 * 1024;

/// A refusal with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageRefusal {
    pub code: &'static str,
    pub detail: String,
}

impl StageRefusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for StageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for StageRefusal {}

/// Missing staged material: the apply never fetches.
pub const UNSTAGED: &str = "bundle_set_update_unstaged";
/// A staged record that does not verify.
pub const STAGE_INVALID: &str = "bundle_set_update_stage_invalid";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageBody {
    pub schema: String,
    pub node_fingerprint: String,
    /// The signed request this stage was made for.
    pub request_digest: String,
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub coordinate: ExactCoordinate,
    /// CAS objects the closure holds, sorted.
    pub object_hashes: BTreeSet<String>,
    /// CAS blobs the closure holds, sorted.
    pub blob_hashes: BTreeSet<String>,
    pub staged_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedUpdate {
    pub body: StageBody,
    /// The node key's signature over the body.
    pub signature: String,
}

impl StagedUpdate {
    pub fn sign(body: StageBody, node_key: &SigningKey) -> Result<Self> {
        use lillux::crypto::Signer as _;
        let signature = node_key.sign(&canonical_bytes(&body)?);
        Ok(Self {
            body,
            signature: encode_signature(&signature),
        })
    }

    /// The digest a signed request names in `staged_record`.
    pub fn digest(&self) -> Result<String> {
        digest_of(&self.body)
    }

    fn verify(&self, node_key: &VerifyingKey) -> Result<()> {
        ensure!(
            self.body.schema == STAGE_SCHEMA,
            "staged record schema is not {STAGE_SCHEMA}"
        );
        ensure!(
            is_digest(&self.body.request_digest)
                && self
                    .body
                    .object_hashes
                    .iter()
                    .chain(&self.body.blob_hashes)
                    .all(|hash| is_digest(hash)),
            "staged record names a hash that is not a SHA-256 digest"
        );
        lillux::crypto::verify_ed25519(
            node_key,
            &canonical_bytes(&self.body)?,
            &decode_signature(&self.signature)?,
        )?;
        Ok(())
    }
}

/// Store a signed staged record under the request digest it names.
pub fn write_stage(store: &Store, staged: &StagedUpdate) -> Result<()> {
    store.queue_stage(&staged.body.request_digest, &serde_json::to_vec(staged)?)
}

/// Read the staged record of `request_digest` and verify it: the node
/// signature, the name it is stored under, and the digest the signed request
/// names. A missing record is `bundle_set_update_unstaged`; one that does not
/// verify is `bundle_set_update_stage_invalid`. Nothing is fetched.
pub fn read_verified_stage(
    store: &Store,
    request_digest: &str,
    expected_digest: &str,
    node_key: &VerifyingKey,
) -> Result<StagedUpdate> {
    let bytes = match store.read_stage(request_digest, MAX_STAGE_BYTES)? {
        Read::Bytes(bytes) => bytes,
        Read::Missing => {
            return Err(StageRefusal::new(UNSTAGED, "no staged record for this request").into());
        }
        Read::TooLarge => {
            return Err(StageRefusal::new(STAGE_INVALID, "the staged record is too large").into());
        }
    };
    let staged: StagedUpdate = serde_json::from_slice(&bytes).map_err(|error| {
        StageRefusal::new(STAGE_INVALID, format!("not a staged record: {error}"))
    })?;
    staged
        .verify(node_key)
        .map_err(|error| StageRefusal::new(STAGE_INVALID, format!("{error:#}")))?;
    if staged.body.request_digest != request_digest {
        return Err(
            StageRefusal::new(STAGE_INVALID, "the record belongs to a different request").into(),
        );
    }
    let digest = staged.digest()?;
    if digest != expected_digest {
        return Err(StageRefusal::new(
            STAGE_INVALID,
            "the record's digest is not the one the signed request names",
        )
        .into());
    }
    Ok(staged)
}

/// Release a request's stage: after a recorded apply, or a withdraw. A stage
/// kept after a refusal is simply not released.
pub fn release_stage(store: &Store, request_digest: &str) -> Result<()> {
    store.remove_stage(request_digest)
}

/// What every staged record holds, for the collection sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StageRoots {
    pub object_hashes: BTreeSet<String>,
    pub blob_hashes: BTreeSet<String>,
}

/// The roots of every staged record under `app_root`. A record that does not
/// verify makes this fail: its roots are unknown, so collecting around it
/// would not be safe.
pub fn staged_update_roots(app_root: &Path, node_key: &VerifyingKey) -> Result<StageRoots> {
    let store = Store::for_app_root(app_root);
    let mut roots = StageRoots::default();
    for request_digest in store.stage_digests()? {
        let bytes = match store.read_stage(&request_digest, MAX_STAGE_BYTES)? {
            Read::Bytes(bytes) => bytes,
            Read::Missing => continue,
            Read::TooLarge => {
                return Err(
                    StageRefusal::new(STAGE_INVALID, "a staged record is too large").into(),
                );
            }
        };
        let staged: StagedUpdate = serde_json::from_slice(&bytes).map_err(|error| {
            StageRefusal::new(STAGE_INVALID, format!("not a staged record: {error}"))
        })?;
        staged
            .verify(node_key)
            .map_err(|error| StageRefusal::new(STAGE_INVALID, format!("{error:#}")))?;
        roots.object_hashes.extend(staged.body.object_hashes);
        roots.blob_hashes.extend(staged.body.blob_hashes);
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[81; 32])
    }

    fn body(request: &str, objects: &[&str]) -> StageBody {
        StageBody {
            schema: STAGE_SCHEMA.to_owned(),
            node_fingerprint: h('c'),
            request_digest: request.to_owned(),
            catalog_remote: "registry".to_owned(),
            catalog_namespace: "official".to_owned(),
            coordinate: ExactCoordinate {
                catalog_publication_attestation_hash: h('1'),
                catalog_publication_hash: h('2'),
                catalog_snapshot_hash: h('3'),
                set_attestation_hash: h('4'),
                set_hash: h('5'),
            },
            object_hashes: objects.iter().map(|object| (*object).to_owned()).collect(),
            blob_hashes: BTreeSet::from([h('b')]),
            staged_at: "2026-12-08T00:00:00Z".to_owned(),
        }
    }

    fn store(dir: &tempfile::TempDir) -> Store {
        let store = Store::for_app_root(dir.path());
        store.create_layout().unwrap();
        store
    }

    fn code(error: &anyhow::Error) -> &'static str {
        error
            .downcast_ref::<StageRefusal>()
            .expect("a typed refusal")
            .code
    }

    #[test]
    fn a_staged_record_round_trips_and_matches_its_named_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let staged = StagedUpdate::sign(body(&h('a'), &[&h('1')]), &key()).unwrap();
        write_stage(&store, &staged).unwrap();
        let read = read_verified_stage(
            &store,
            &h('a'),
            &staged.digest().unwrap(),
            &key().verifying_key(),
        )
        .unwrap();
        assert_eq!(read, staged);
    }

    #[test]
    fn missing_staged_material_is_refused_unstaged_and_nothing_is_fetched() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let error =
            read_verified_stage(&store, &h('a'), &h('9'), &key().verifying_key()).unwrap_err();
        assert_eq!(code(&error), UNSTAGED);
    }

    #[test]
    fn a_record_signed_by_another_key_is_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let other = SigningKey::from_bytes(&[82; 32]);
        let staged = StagedUpdate::sign(body(&h('a'), &[&h('1')]), &other).unwrap();
        write_stage(&store, &staged).unwrap();
        let error = read_verified_stage(
            &store,
            &h('a'),
            &staged.digest().unwrap(),
            &key().verifying_key(),
        )
        .unwrap_err();
        assert_eq!(code(&error), STAGE_INVALID);
    }

    #[test]
    fn a_digest_the_request_does_not_name_is_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let staged = StagedUpdate::sign(body(&h('a'), &[&h('1')]), &key()).unwrap();
        write_stage(&store, &staged).unwrap();
        let error =
            read_verified_stage(&store, &h('a'), &h('9'), &key().verifying_key()).unwrap_err();
        assert_eq!(code(&error), STAGE_INVALID);
    }

    #[test]
    fn a_record_stored_under_another_requests_name_is_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let staged = StagedUpdate::sign(body(&h('a'), &[&h('1')]), &key()).unwrap();
        store
            .queue_stage(&h('d'), &serde_json::to_vec(&staged).unwrap())
            .unwrap();
        let error = read_verified_stage(
            &store,
            &h('d'),
            &staged.digest().unwrap(),
            &key().verifying_key(),
        )
        .unwrap_err();
        assert_eq!(code(&error), STAGE_INVALID);
    }

    #[test]
    fn the_roots_are_every_staged_records_closure_until_it_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let first = StagedUpdate::sign(body(&h('a'), &[&h('1'), &h('2')]), &key()).unwrap();
        let second = StagedUpdate::sign(body(&h('d'), &[&h('3')]), &key()).unwrap();
        write_stage(&store, &first).unwrap();
        write_stage(&store, &second).unwrap();
        let roots = staged_update_roots(dir.path(), &key().verifying_key()).unwrap();
        assert_eq!(
            roots.object_hashes,
            BTreeSet::from([h('1'), h('2'), h('3')])
        );
        assert_eq!(roots.blob_hashes, BTreeSet::from([h('b')]));
        release_stage(&store, &h('a')).unwrap();
        let after = staged_update_roots(dir.path(), &key().verifying_key()).unwrap();
        assert_eq!(after.object_hashes, BTreeSet::from([h('3')]));
        release_stage(&store, &h('d')).unwrap();
        let empty = staged_update_roots(dir.path(), &key().verifying_key()).unwrap();
        assert!(empty.object_hashes.is_empty() && empty.blob_hashes.is_empty());
    }

    #[test]
    fn a_staged_record_that_does_not_verify_stops_the_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        let other = SigningKey::from_bytes(&[82; 32]);
        let staged = StagedUpdate::sign(body(&h('a'), &[&h('1')]), &other).unwrap();
        write_stage(&store, &staged).unwrap();
        let error = staged_update_roots(dir.path(), &key().verifying_key()).unwrap_err();
        assert_eq!(code(&error), STAGE_INVALID);
    }
}
