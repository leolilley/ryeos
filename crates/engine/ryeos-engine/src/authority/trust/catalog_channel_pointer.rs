//! Catalog channel pointers: a catalog-publisher signed document that says
//! which exact catalog coordinate one official set's channel stands at.
//!
//! A keyless reader resolves `(set name, channel)` to an exact coordinate
//! through a publication whose root is one of these documents. The pointer
//! discloses the same six fields the catalog's own resolve discloses
//! (namespace, publication attestation, snapshot, set name, channel, set
//! attestation), carries the full five-hash coordinate, and states a
//! monotonic `sequence` and a `not_after`. Three of the coordinate's hashes
//! repeat disclosed fields; a pointer whose coordinate disagrees with its own
//! fields is refused.
//!
//! The signature is the one catalog attestations use: Ed25519 over the
//! canonical JSON of the document without its `signature` field, base64
//! encoded, with the signer's fingerprint inside the signed bytes. The
//! verifier names the key it expects; the document never chooses its own.
//!
//! Verifying a pointer says only that the named catalog publisher signed it.
//! Whether that publisher is current for the namespace, and whether the
//! coordinate it names is still served, is judged by the catalog reader.

use base64::Engine as _;
use lillux::crypto::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::publication::{is_bundle_version, is_publication_hash, is_publication_name};
use super::publication_index::INDEX_CLOCK_SKEW_SECS;

/// Schema tag of the pointer body.
pub const CATALOG_CHANNEL_POINTER_SCHEMA: &str = "ryeos.catalog-channel-pointer/v1";
/// Largest pointer document a reader parses, in bytes.
pub const MAX_CATALOG_CHANNEL_POINTER_BYTES: usize = 16 * 1024;

/// Why a pointer was refused. Every refusal has a stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelPointerRefusal {
    #[error("catalog_channel_pointer_malformed: {0}")]
    Malformed(String),
    #[error(
        "catalog_channel_pointer_format_unsupported: the pointer is format {found}; this node \
         reads only {CATALOG_CHANNEL_POINTER_SCHEMA}"
    )]
    FormatUnsupported { found: String },
    #[error(
        "catalog_channel_pointer_signature_invalid: the pointer is not signed by the expected \
         catalog publisher key"
    )]
    BadSignature,
    #[error(
        "catalog_channel_pointer_coordinate_disagrees: the coordinate's {field} is not the \
         pointer's disclosed {field}"
    )]
    CoordinateDisagrees { field: &'static str },
    #[error("catalog_channel_pointer_expired: the pointer's not_after has passed")]
    Expired,
}

impl ChannelPointerRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "catalog_channel_pointer_malformed",
            Self::FormatUnsupported { .. } => "catalog_channel_pointer_format_unsupported",
            Self::BadSignature => "catalog_channel_pointer_signature_invalid",
            Self::CoordinateDisagrees { .. } => "catalog_channel_pointer_coordinate_disagrees",
            Self::Expired => "catalog_channel_pointer_expired",
        }
    }
}

fn malformed(text: impl Into<String>) -> ChannelPointerRefusal {
    ChannelPointerRefusal::Malformed(text.into())
}

/// The exact immutable coordinate a channel resolves to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelPointerCoordinate {
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
}

/// The pointer body the catalog publisher signs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogChannelPointerBody {
    pub schema: String,
    pub catalog_namespace: String,
    pub catalog_publication_attestation_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_name: String,
    pub channel: String,
    pub set_attestation_hash: String,
    pub coordinate: ChannelPointerCoordinate,
    /// Moves up whenever the channel moves.
    pub sequence: u64,
    /// RFC 3339 UTC instant after which the pointer is not relied on.
    pub not_after: String,
}

impl CatalogChannelPointerBody {
    /// Build a body whose disclosed fields are copied from `coordinate`, so
    /// the two agree by construction.
    pub fn new(
        catalog_namespace: &str,
        set_name: &str,
        channel: &str,
        coordinate: ChannelPointerCoordinate,
        sequence: u64,
        not_after: &str,
    ) -> Self {
        Self {
            schema: CATALOG_CHANNEL_POINTER_SCHEMA.to_owned(),
            catalog_namespace: catalog_namespace.to_owned(),
            catalog_publication_attestation_hash: coordinate
                .catalog_publication_attestation_hash
                .clone(),
            catalog_snapshot_hash: coordinate.catalog_snapshot_hash.clone(),
            set_name: set_name.to_owned(),
            channel: channel.to_owned(),
            set_attestation_hash: coordinate.set_attestation_hash.clone(),
            coordinate,
            sequence,
            not_after: not_after.to_owned(),
        }
    }

    /// Shape checks that need no key and no clock: the schema, the labels,
    /// every hash, the instant, and that the coordinate repeats the disclosed
    /// fields exactly.
    pub fn validate(&self) -> Result<(), ChannelPointerRefusal> {
        if self.schema != CATALOG_CHANNEL_POINTER_SCHEMA {
            return Err(ChannelPointerRefusal::FormatUnsupported {
                found: self.schema.clone(),
            });
        }
        if self.catalog_namespace.is_empty()
            || self.catalog_namespace.len() > 128
            || self.catalog_namespace.chars().any(char::is_whitespace)
        {
            return Err(malformed(
                "catalog_namespace must be 1 to 128 bytes without whitespace",
            ));
        }
        // The set name and channel are what a publication record of this
        // pointer names, so they obey the record's own rules.
        if !is_publication_name(&self.set_name) {
            return Err(malformed("set_name must be 1 to 128 bytes without `/`"));
        }
        if !is_bundle_version(&self.channel) {
            return Err(malformed(
                "channel must be 1 to 64 bytes of [0-9A-Za-z.+_-], numeric labels in three parts",
            ));
        }
        let hashes = [
            (
                "catalog_publication_attestation_hash",
                &self.catalog_publication_attestation_hash,
            ),
            ("catalog_snapshot_hash", &self.catalog_snapshot_hash),
            ("set_attestation_hash", &self.set_attestation_hash),
            (
                "coordinate.catalog_publication_attestation_hash",
                &self.coordinate.catalog_publication_attestation_hash,
            ),
            (
                "coordinate.catalog_publication_hash",
                &self.coordinate.catalog_publication_hash,
            ),
            (
                "coordinate.catalog_snapshot_hash",
                &self.coordinate.catalog_snapshot_hash,
            ),
            (
                "coordinate.set_attestation_hash",
                &self.coordinate.set_attestation_hash,
            ),
            ("coordinate.set_hash", &self.coordinate.set_hash),
        ];
        for (field, value) in hashes {
            if !is_publication_hash(value) {
                return Err(malformed(format!(
                    "{field} is not a lowercase SHA-256 digest"
                )));
            }
        }
        if lillux::time::unix_secs_from_iso8601(&self.not_after).is_none() {
            return Err(malformed("not_after is not a canonical UTC instant"));
        }
        let agree = [
            (
                "catalog_publication_attestation_hash",
                &self.coordinate.catalog_publication_attestation_hash,
                &self.catalog_publication_attestation_hash,
            ),
            (
                "catalog_snapshot_hash",
                &self.coordinate.catalog_snapshot_hash,
                &self.catalog_snapshot_hash,
            ),
            (
                "set_attestation_hash",
                &self.coordinate.set_attestation_hash,
                &self.set_attestation_hash,
            ),
        ];
        for (field, in_coordinate, disclosed) in agree {
            if in_coordinate != disclosed {
                return Err(ChannelPointerRefusal::CoordinateDisagrees { field });
            }
        }
        Ok(())
    }

    pub fn not_after_secs(&self) -> u64 {
        lillux::time::unix_secs_from_iso8601(&self.not_after).unwrap_or(0)
    }

    /// Refuse a pointer whose `not_after` has passed at `now`, allowing
    /// [`INDEX_CLOCK_SKEW_SECS`] of difference between the clocks.
    pub fn check_not_expired(&self, now: u64) -> Result<(), ChannelPointerRefusal> {
        let not_after = lillux::time::unix_secs_from_iso8601(&self.not_after)
            .ok_or_else(|| malformed("not_after is not a canonical UTC instant"))?;
        if not_after.saturating_add(INDEX_CLOCK_SKEW_SECS) < now {
            return Err(ChannelPointerRefusal::Expired);
        }
        Ok(())
    }
}

/// A pointer with its signer's fingerprint and signature. The stored and
/// served form is the canonical JSON of this document; its SHA-256 is the
/// content-store object hash a publication record names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCatalogChannelPointer {
    pub body: CatalogChannelPointerBody,
    /// Fingerprint of the catalog publisher key that signed, inside the
    /// signed bytes.
    pub publisher: String,
    /// Base64 Ed25519 signature over [`Self::signing_bytes`].
    pub signature: String,
}

impl SignedCatalogChannelPointer {
    /// Sign `body` with the catalog publisher key.
    pub fn sign(
        body: CatalogChannelPointerBody,
        key: &SigningKey,
    ) -> Result<Self, ChannelPointerRefusal> {
        body.validate()?;
        let mut pointer = Self {
            body,
            publisher: lillux::crypto::fingerprint(&key.verifying_key()),
            signature: String::new(),
        };
        let signature = key.sign(&pointer.signing_bytes()?);
        pointer.signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        Ok(pointer)
    }

    /// The canonical JSON of the document without its `signature` field:
    /// what the publisher signs.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, ChannelPointerRefusal> {
        let mut value = serde_json::to_value(self)
            .map_err(|error| malformed(format!("serialize the pointer: {error}")))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("signature");
        }
        lillux::canonical_json(&value)
            .map(String::into_bytes)
            .map_err(|_| malformed("the pointer is not canonicalizable"))
    }

    /// The canonical JSON of the whole signed document: the bytes stored and
    /// served.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ChannelPointerRefusal> {
        let value = serde_json::to_value(self)
            .map_err(|error| malformed(format!("serialize the pointer: {error}")))?;
        lillux::canonical_json(&value)
            .map(String::into_bytes)
            .map_err(|_| malformed("the pointer is not canonicalizable"))
    }

    /// SHA-256 of [`Self::canonical_bytes`]: the content-store object hash.
    pub fn content_hash(&self) -> Result<String, ChannelPointerRefusal> {
        Ok(lillux::sha256_hex(&self.canonical_bytes()?))
    }

    /// Parse `bytes` and check everything that needs no key: the bound, the
    /// canonical encoding, the body's shape and that the coordinate agrees
    /// with the disclosed fields. The signature is NOT checked; nothing read
    /// this way may be relied on until [`Self::parse_and_verify`] passes.
    pub fn parse_unverified(bytes: &[u8]) -> Result<Self, ChannelPointerRefusal> {
        if bytes.len() > MAX_CATALOG_CHANNEL_POINTER_BYTES {
            return Err(malformed(format!(
                "the pointer exceeds {MAX_CATALOG_CHANNEL_POINTER_BYTES} bytes"
            )));
        }
        let pointer: Self = serde_json::from_slice(bytes)
            .map_err(|error| malformed(format!("the pointer does not parse: {error}")))?;
        if pointer.canonical_bytes()? != bytes {
            return Err(malformed("the pointer bytes are not canonical JSON"));
        }
        pointer.body.validate()?;
        if !is_publication_hash(&pointer.publisher) {
            return Err(malformed("publisher is not a SHA-256 fingerprint"));
        }
        Ok(pointer)
    }

    /// Parse `bytes` and verify the pointer was signed by `publisher_key`:
    /// the shape and coordinate checks of [`Self::parse_unverified`], the
    /// named publisher is that key's fingerprint, and the signature verifies
    /// under it. Expiry is checked apart, by
    /// [`CatalogChannelPointerBody::check_not_expired`].
    pub fn parse_and_verify(
        bytes: &[u8],
        publisher_key: &VerifyingKey,
    ) -> Result<Self, ChannelPointerRefusal> {
        let pointer = Self::parse_unverified(bytes)?;
        if pointer.publisher != lillux::crypto::fingerprint(publisher_key) {
            return Err(ChannelPointerRefusal::BadSignature);
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&pointer.signature)
            .map_err(|_| ChannelPointerRefusal::BadSignature)?;
        let signature =
            Signature::from_slice(&raw).map_err(|_| ChannelPointerRefusal::BadSignature)?;
        publisher_key
            .verify(&pointer.signing_bytes()?, &signature)
            .map_err(|_| ChannelPointerRefusal::BadSignature)?;
        Ok(pointer)
    }
}

/// Write `pointer` into `cas` and return the content hash a publication record
/// names as its `pointer_hash`. The canonical document is held as a content
/// blob, not as a typed object: it carries no object `kind`, so the store's
/// object walks (closure reads, the collector's sweep) never parse it, and a
/// collector keeps it by naming its hash as a blob root.
pub fn store_channel_pointer(
    cas: &lillux::CasStore,
    pointer: &SignedCatalogChannelPointer,
) -> anyhow::Result<String> {
    let bytes = pointer.canonical_bytes()?;
    if bytes.len() > MAX_CATALOG_CHANNEL_POINTER_BYTES {
        anyhow::bail!("the pointer exceeds {MAX_CATALOG_CHANNEL_POINTER_BYTES} bytes");
    }
    cas.store_blob(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn publisher() -> SigningKey {
        SigningKey::from_bytes(&[5; 32])
    }

    fn coordinate() -> ChannelPointerCoordinate {
        ChannelPointerCoordinate {
            catalog_publication_attestation_hash: "1".repeat(64),
            catalog_publication_hash: "2".repeat(64),
            catalog_snapshot_hash: "3".repeat(64),
            set_attestation_hash: "4".repeat(64),
            set_hash: "5".repeat(64),
        }
    }

    fn body() -> CatalogChannelPointerBody {
        CatalogChannelPointerBody::new(
            "ryeos-official",
            "core-set",
            "stable",
            coordinate(),
            7,
            &lillux::time::iso8601_from_unix_secs(NOW + 86_400),
        )
    }

    fn signed_bytes(body: CatalogChannelPointerBody, key: &SigningKey) -> Vec<u8> {
        SignedCatalogChannelPointer::sign(body, key)
            .unwrap()
            .canonical_bytes()
            .unwrap()
    }

    /// Sign a body without the shape check `sign` runs, as a hostile or
    /// broken publisher could.
    fn signed_bytes_unchecked(body: CatalogChannelPointerBody, key: &SigningKey) -> Vec<u8> {
        let mut pointer = SignedCatalogChannelPointer {
            body,
            publisher: lillux::crypto::fingerprint(&key.verifying_key()),
            signature: String::new(),
        };
        let signature = key.sign(&pointer.signing_bytes().unwrap());
        pointer.signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        pointer.canonical_bytes().unwrap()
    }

    #[test]
    fn pointer_body_carries_the_six_fields_the_coordinate_sequence_and_not_after() {
        let bytes = signed_bytes(body(), &publisher());
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut fields: Vec<&str> = value["body"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            vec![
                "catalog_namespace",
                "catalog_publication_attestation_hash",
                "catalog_snapshot_hash",
                "channel",
                "coordinate",
                "not_after",
                "schema",
                "sequence",
                "set_attestation_hash",
                "set_name",
            ]
        );
        assert_eq!(value["body"]["schema"], CATALOG_CHANNEL_POINTER_SCHEMA);
        assert_eq!(value["body"]["coordinate"]["set_hash"], "5".repeat(64));

        let pointer =
            SignedCatalogChannelPointer::parse_and_verify(&bytes, &publisher().verifying_key())
                .unwrap();
        assert_eq!(pointer.body, body());
        assert_eq!(pointer.body.coordinate, coordinate());
        assert_eq!(pointer.body.sequence, 7);
        assert_eq!(
            pointer.publisher,
            lillux::crypto::fingerprint(&publisher().verifying_key())
        );
        assert_eq!(pointer.content_hash().unwrap(), lillux::sha256_hex(&bytes));
        pointer.body.check_not_expired(NOW).unwrap();

        // Any edit to the signed bytes stops it verifying.
        let mut edited = pointer.clone();
        edited.body.sequence = 8;
        let edited = edited.canonical_bytes().unwrap();
        assert_eq!(
            SignedCatalogChannelPointer::parse_and_verify(&edited, &publisher().verifying_key())
                .unwrap_err()
                .code(),
            "catalog_channel_pointer_signature_invalid"
        );

        // An empty label is refused.
        let mut empty = body();
        empty.channel = String::new();
        assert_eq!(
            SignedCatalogChannelPointer::parse_and_verify(
                &signed_bytes_unchecked(empty, &publisher()),
                &publisher().verifying_key()
            )
            .unwrap_err()
            .code(),
            "catalog_channel_pointer_malformed"
        );

        // Another schema is refused, typed.
        let mut other = body();
        other.schema = "ryeos.catalog-channel-pointer/v9".to_owned();
        assert_eq!(
            SignedCatalogChannelPointer::parse_and_verify(
                &signed_bytes_unchecked(other, &publisher()),
                &publisher().verifying_key()
            )
            .unwrap_err()
            .code(),
            "catalog_channel_pointer_format_unsupported"
        );
    }

    #[test]
    fn pointer_signed_by_another_key_is_refused() {
        let other = SigningKey::from_bytes(&[6; 32]);
        let bytes = signed_bytes(body(), &other);
        assert_eq!(
            SignedCatalogChannelPointer::parse_and_verify(&bytes, &publisher().verifying_key())
                .unwrap_err(),
            ChannelPointerRefusal::BadSignature
        );

        // Naming the expected publisher does not help: the signature is
        // still the other key's.
        let mut forged: SignedCatalogChannelPointer = serde_json::from_slice(&bytes).unwrap();
        forged.publisher = lillux::crypto::fingerprint(&publisher().verifying_key());
        let forged = forged.canonical_bytes().unwrap();
        assert_eq!(
            SignedCatalogChannelPointer::parse_and_verify(&forged, &publisher().verifying_key())
                .unwrap_err(),
            ChannelPointerRefusal::BadSignature
        );
    }

    #[test]
    fn pointer_whose_coordinate_disagrees_with_its_fields_is_refused() {
        let cases: [(&str, fn(&mut CatalogChannelPointerBody)); 3] = [
            (
                "catalog_publication_attestation_hash",
                |body: &mut CatalogChannelPointerBody| {
                    body.coordinate.catalog_publication_attestation_hash = "9".repeat(64)
                },
            ),
            (
                "catalog_snapshot_hash",
                |body: &mut CatalogChannelPointerBody| body.catalog_snapshot_hash = "9".repeat(64),
            ),
            (
                "set_attestation_hash",
                |body: &mut CatalogChannelPointerBody| {
                    body.coordinate.set_attestation_hash = "9".repeat(64)
                },
            ),
        ];
        for (field, edit) in cases {
            let mut body = body();
            edit(&mut body);
            assert_eq!(
                SignedCatalogChannelPointer::sign(body.clone(), &publisher()).unwrap_err(),
                ChannelPointerRefusal::CoordinateDisagrees { field }
            );
            let bytes = signed_bytes_unchecked(body, &publisher());
            assert_eq!(
                SignedCatalogChannelPointer::parse_and_verify(&bytes, &publisher().verifying_key())
                    .unwrap_err(),
                ChannelPointerRefusal::CoordinateDisagrees { field }
            );
        }
    }

    #[test]
    fn expired_pointer_refused() {
        let pointer = SignedCatalogChannelPointer::parse_and_verify(
            &signed_bytes(body(), &publisher()),
            &publisher().verifying_key(),
        )
        .unwrap();
        let not_after = NOW + 86_400;
        pointer.body.check_not_expired(not_after).unwrap();
        // Within the stated skew it still holds.
        pointer
            .body
            .check_not_expired(not_after + INDEX_CLOCK_SKEW_SECS)
            .unwrap();
        assert_eq!(
            pointer
                .body
                .check_not_expired(not_after + INDEX_CLOCK_SKEW_SECS + 1)
                .unwrap_err()
                .code(),
            "catalog_channel_pointer_expired"
        );
    }
}
