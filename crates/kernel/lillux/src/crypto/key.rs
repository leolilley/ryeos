//! The one parse and verify path for public keys, signatures and key
//! fingerprints.
//!
//! A public key travels as `<algorithm>:<base64>` (standard alphabet, padded):
//! `ed25519:` carries the 32-byte key, `p256:` the 65-byte uncompressed SEC1
//! point of an ECDSA P-256 key. Anything else is refused typed. A key is
//! opaque: callers ask what algorithm it is, verify with it, fingerprint it,
//! and admit it for a role with [`PublicKey::require`]; the bytes and the
//! library types stay inside Lillux.
//!
//! Verification:
//! - Ed25519 verifies strictly; a small-order key is refused when parsed, and
//!   a signature that verifies only under the non-strict rules is refused with
//!   its own code, so a node can tell it from a forgery.
//! - P-256 is ECDSA with SHA-256 over a fixed-length `r || s` signature. A
//!   signature whose `s` is above half the group order is refused as
//!   non-canonical before the curve check, so a signature is never malleable.
//!   The key is checked to be a point on the curve when it is parsed.
//!
//! Fingerprints:
//! - Ed25519: SHA-256 of the raw 32-byte key, the value every existing pin,
//!   grant and principal id is keyed by.
//! - P-256: SHA-256 of `p256:` followed by the 65 raw point bytes, so the
//!   algorithm is part of the hashed bytes and no key of one algorithm can
//!   share a fingerprint with a key of the other.
//!
//! Both render as 64 lowercase hex characters. Nothing infers a key's
//! algorithm from its fingerprint.

use base64::Engine as _;
use sha2::Digest as _;
use std::fmt;

/// The signature algorithms a public key can belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    Ed25519,
    P256,
}

impl KeyAlgorithm {
    /// The tag that names this algorithm in `<tag>:<base64>`.
    pub const fn tag(self) -> &'static str {
        match self {
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::P256 => "p256",
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "ed25519" => Some(KeyAlgorithm::Ed25519),
            "p256" => Some(KeyAlgorithm::P256),
            _ => None,
        }
    }

    const fn signature_len(self) -> usize {
        match self {
            KeyAlgorithm::Ed25519 => ED25519_SIGNATURE_LEN,
            KeyAlgorithm::P256 => P256_SIGNATURE_LEN,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            KeyAlgorithm::Ed25519 => ED25519_KEY_LEN,
            KeyAlgorithm::P256 => P256_KEY_LEN,
        }
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

const ED25519_KEY_LEN: usize = 32;
const P256_KEY_LEN: usize = 65;
const P256_COMPRESSED_LEN: usize = 33;
const SEC1_UNCOMPRESSED: u8 = 0x04;
const ED25519_SIGNATURE_LEN: usize = 64;
const P256_SIGNATURE_LEN: usize = 64;
/// The longest signature this path reads. A signature's length is judged
/// against its key's algorithm at verification, so no caller assumes one size.
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
/// Longest unknown tag echoed back in a refusal.
const MAX_ECHOED_TAG: usize = 32;

/// floor(n / 2) for the P-256 group order n, big-endian: the largest `s` a
/// canonical signature may carry.
const P256_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Why a key's bytes were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MalformedKey {
    /// The text after the tag is not standard padded base64.
    Base64,
    /// The decoded key has the wrong length for its algorithm.
    Length { expected: usize, found: usize },
    /// A compressed P-256 point; keys travel uncompressed.
    CompressedPoint,
    /// A 65-byte P-256 key whose first byte is not the uncompressed marker.
    NotUncompressedPoint,
    /// A key that is not a valid point on its curve.
    NotAPoint,
    /// An Ed25519 key of small order.
    SmallOrder,
}

impl fmt::Display for MalformedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MalformedKey::Base64 => f.write_str("not standard padded base64"),
            MalformedKey::Length { expected, found } => {
                write!(f, "{found} bytes where {expected} are required")
            }
            MalformedKey::CompressedPoint => {
                f.write_str("a compressed point; the uncompressed SEC1 point is required")
            }
            MalformedKey::NotUncompressedPoint => f.write_str("not an uncompressed SEC1 point"),
            MalformedKey::NotAPoint => f.write_str("not a valid curve point"),
            MalformedKey::SmallOrder => f.write_str("a small-order key"),
        }
    }
}

/// A public key that could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyParseError {
    /// The text has no `<algorithm>:` tag.
    MissingTag,
    /// The tag names no algorithm this path supports.
    UnknownAlgorithm { tag: String },
    /// The tag is known and the bytes are refused.
    Malformed {
        algorithm: KeyAlgorithm,
        reason: MalformedKey,
    },
    /// The point check could not run (no entropy for its ephemeral key).
    CheckUnavailable { algorithm: KeyAlgorithm },
}

impl KeyParseError {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            KeyParseError::MissingTag | KeyParseError::Malformed { .. } => "key_malformed",
            KeyParseError::UnknownAlgorithm { .. } => "key_algorithm_unknown",
            KeyParseError::CheckUnavailable { .. } => "key_check_unavailable",
        }
    }
}

impl fmt::Display for KeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyParseError::MissingTag => f.write_str("key has no <algorithm>: tag"),
            KeyParseError::UnknownAlgorithm { tag } => {
                write!(f, "key algorithm {tag:?} is not supported")
            }
            KeyParseError::Malformed { algorithm, reason } => {
                write!(f, "{algorithm} key is malformed: {reason}")
            }
            KeyParseError::CheckUnavailable { algorithm } => {
                write!(f, "{algorithm} key could not be checked: no entropy")
            }
        }
    }
}

impl std::error::Error for KeyParseError {}

/// A key whose algorithm the role it was offered for does not admit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyNotAdmitted {
    pub role: String,
    pub algorithm: KeyAlgorithm,
}

impl KeyNotAdmitted {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        "key_algorithm_not_admitted_for_role"
    }
}

impl fmt::Display for KeyNotAdmitted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a {} key is not admitted for the role {}",
            self.algorithm, self.role
        )
    }
}

impl std::error::Error for KeyNotAdmitted {}

/// A signature that did not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The signature names one algorithm and the key is of another.
    AlgorithmMismatch {
        key: KeyAlgorithm,
        signature: KeyAlgorithm,
    },
    /// The signature's length is not its key's algorithm's length.
    Malformed {
        algorithm: KeyAlgorithm,
        expected: usize,
        found: usize,
    },
    /// A P-256 signature with a high `s`.
    NonCanonical,
    /// An Ed25519 signature that verifies only under the non-strict rules
    /// (a small-order or non-canonical component), which this path refuses.
    Ed25519NotStrict,
    /// The signature does not verify over the message with this key.
    Invalid,
}

impl VerifyError {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            VerifyError::AlgorithmMismatch { .. } => "signature_algorithm_mismatch",
            VerifyError::Malformed { .. } => "signature_malformed",
            VerifyError::NonCanonical => "signature_non_canonical",
            VerifyError::Ed25519NotStrict => "ed25519_signature_not_strict",
            VerifyError::Invalid => "signature_invalid",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::AlgorithmMismatch { key, signature } => {
                write!(f, "a {signature} signature cannot verify with a {key} key")
            }
            VerifyError::Malformed {
                algorithm,
                expected,
                found,
            } => write!(
                f,
                "a {algorithm} signature is {expected} bytes, this one is {found}"
            ),
            VerifyError::NonCanonical => f.write_str("signature is not canonical (high S)"),
            VerifyError::Ed25519NotStrict => {
                f.write_str("Ed25519 signature verifies only under the non-strict rules")
            }
            VerifyError::Invalid => f.write_str("signature does not verify"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// A signature that could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureParseError {
    MissingTag,
    UnknownAlgorithm { tag: String },
    Base64,
    Length { found: usize },
}

impl SignatureParseError {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            SignatureParseError::UnknownAlgorithm { .. } => "signature_algorithm_unknown",
            _ => "signature_malformed",
        }
    }
}

impl fmt::Display for SignatureParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureParseError::MissingTag => f.write_str("signature has no <algorithm>: tag"),
            SignatureParseError::UnknownAlgorithm { tag } => {
                write!(f, "signature algorithm {tag:?} is not supported")
            }
            SignatureParseError::Base64 => f.write_str("signature is not standard padded base64"),
            SignatureParseError::Length { found } => {
                write!(
                    f,
                    "signature is {found} bytes; between 1 and {MAX_SIGNATURE_BYTES} are read"
                )
            }
        }
    }
}

impl std::error::Error for SignatureParseError {}

#[derive(Clone, PartialEq, Eq, Hash)]
enum KeyInner {
    Ed25519(ed25519_dalek::VerifyingKey),
    P256([u8; P256_KEY_LEN]),
}

/// A parsed public key of one admitted-format algorithm.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(KeyInner);

impl PublicKey {
    /// Parse `<algorithm>:<base64>`.
    pub fn parse(text: &str) -> Result<Self, KeyParseError> {
        let (tag, encoded) = text.split_once(':').ok_or(KeyParseError::MissingTag)?;
        let algorithm =
            KeyAlgorithm::from_tag(tag).ok_or_else(|| KeyParseError::UnknownAlgorithm {
                tag: tag.chars().take(MAX_ECHOED_TAG).collect(),
            })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| KeyParseError::Malformed {
                algorithm,
                reason: MalformedKey::Base64,
            })?;
        Self::from_raw(algorithm, &bytes)
    }

    /// Parse `ed25519:<base64>`: the tagged form, refusing any other
    /// algorithm. For the places that admit Ed25519 only.
    pub fn parse_ed25519(text: &str) -> Result<Self, KeyParseError> {
        let key = Self::parse(text)?;
        if key.algorithm() != KeyAlgorithm::Ed25519 {
            return Err(KeyParseError::UnknownAlgorithm {
                tag: key.algorithm().tag().to_string(),
            });
        }
        Ok(key)
    }

    /// A key from its raw bytes, for stores that hold the bytes untagged.
    pub fn from_raw(algorithm: KeyAlgorithm, bytes: &[u8]) -> Result<Self, KeyParseError> {
        let malformed = |reason| KeyParseError::Malformed { algorithm, reason };
        match algorithm {
            KeyAlgorithm::Ed25519 => {
                let raw: [u8; ED25519_KEY_LEN] = bytes.try_into().map_err(|_| {
                    malformed(MalformedKey::Length {
                        expected: ED25519_KEY_LEN,
                        found: bytes.len(),
                    })
                })?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&raw)
                    .map_err(|_| malformed(MalformedKey::NotAPoint))?;
                Self::from_ed25519(key)
            }
            KeyAlgorithm::P256 => {
                if bytes.len() == P256_COMPRESSED_LEN && matches!(bytes[0], 0x02 | 0x03) {
                    return Err(malformed(MalformedKey::CompressedPoint));
                }
                let raw: [u8; P256_KEY_LEN] = bytes.try_into().map_err(|_| {
                    malformed(MalformedKey::Length {
                        expected: algorithm.key_len(),
                        found: bytes.len(),
                    })
                })?;
                if raw[0] != SEC1_UNCOMPRESSED {
                    return Err(malformed(MalformedKey::NotUncompressedPoint));
                }
                match p256_point_is_valid(&raw) {
                    Some(true) => Ok(PublicKey(KeyInner::P256(raw))),
                    Some(false) => Err(malformed(MalformedKey::NotAPoint)),
                    None => Err(KeyParseError::CheckUnavailable { algorithm }),
                }
            }
        }
    }

    /// Wrap an Ed25519 verifying key, refusing a small-order key.
    pub(crate) fn from_ed25519(key: ed25519_dalek::VerifyingKey) -> Result<Self, KeyParseError> {
        if key.is_weak() {
            return Err(KeyParseError::Malformed {
                algorithm: KeyAlgorithm::Ed25519,
                reason: MalformedKey::SmallOrder,
            });
        }
        Ok(PublicKey(KeyInner::Ed25519(key)))
    }

    /// An Ed25519 public key from SubjectPublicKeyInfo PEM text, refusing a
    /// small-order key (the form the platform's published keys are kept in).
    pub fn from_public_key_pem(pem: &str) -> anyhow::Result<Self> {
        use ed25519_dalek::pkcs8::DecodePublicKey as _;
        let key = ed25519_dalek::VerifyingKey::from_public_key_pem(pem)
            .map_err(|error| anyhow::anyhow!("failed to decode public key: {error}"))?;
        Self::from_ed25519(key).map_err(|error| anyhow::anyhow!("refused public key: {error}"))
    }

    /// The SubjectPublicKeyInfo PEM text of an Ed25519 key; `None` for another
    /// algorithm.
    pub fn to_public_key_pem(&self) -> Option<String> {
        use ed25519_dalek::pkcs8::EncodePublicKey as _;
        match &self.0 {
            KeyInner::Ed25519(key) => Some(
                key.to_public_key_pem(Default::default())
                    .expect("encoding a valid Ed25519 public key to SPKI PEM cannot fail"),
            ),
            KeyInner::P256(_) => None,
        }
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        match &self.0 {
            KeyInner::Ed25519(_) => KeyAlgorithm::Ed25519,
            KeyInner::P256(_) => KeyAlgorithm::P256,
        }
    }

    /// The raw key bytes: 32 for Ed25519, the 65-byte point for P-256.
    pub fn raw_bytes(&self) -> &[u8] {
        match &self.0 {
            KeyInner::Ed25519(key) => key.as_bytes(),
            KeyInner::P256(raw) => raw,
        }
    }

    /// The Ed25519 library key, for this crate's own tests.
    #[cfg(test)]
    pub(crate) fn as_ed25519(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        match &self.0 {
            KeyInner::Ed25519(key) => Some(key),
            KeyInner::P256(_) => None,
        }
    }

    /// `<algorithm>:<base64>`, the form [`PublicKey::parse`] reads.
    pub fn to_tagged_string(&self) -> String {
        format!(
            "{}:{}",
            self.algorithm().tag(),
            base64::engine::general_purpose::STANDARD.encode(self.raw_bytes())
        )
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let digest: [u8; 32] = match &self.0 {
            KeyInner::Ed25519(key) => sha2::Sha256::digest(key.as_bytes()).into(),
            KeyInner::P256(raw) => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(KeyAlgorithm::P256.tag().as_bytes());
                hasher.update(b":");
                hasher.update(raw);
                hasher.finalize().into()
            }
        };
        Fingerprint(digest)
    }

    /// Admit this key for `role` only when its algorithm is in `admitted`.
    pub fn require(&self, admitted: &[KeyAlgorithm], role: &str) -> Result<&Self, KeyNotAdmitted> {
        if admitted.contains(&self.algorithm()) {
            Ok(self)
        } else {
            Err(KeyNotAdmitted {
                role: role.to_string(),
                algorithm: self.algorithm(),
            })
        }
    }

    /// Verify `signature` over `message` with this key's algorithm.
    pub fn verify(&self, message: &[u8], signature: &KeySignature) -> Result<(), VerifyError> {
        let algorithm = self.algorithm();
        let bytes = signature.as_bytes();
        if bytes.len() != algorithm.signature_len() {
            return Err(VerifyError::Malformed {
                algorithm,
                expected: algorithm.signature_len(),
                found: bytes.len(),
            });
        }
        match &self.0 {
            KeyInner::Ed25519(key) => {
                let mut fixed = [0u8; ED25519_SIGNATURE_LEN];
                fixed.copy_from_slice(bytes);
                let signature = ed25519_dalek::Signature::from_bytes(&fixed);
                if key.verify_strict(message, &signature).is_ok() {
                    return Ok(());
                }
                // The one sanctioned plain verify: only after the strict check
                // refused, to tell a non-strict-only signature from an invalid one.
                #[allow(clippy::disallowed_methods)]
                let non_strict = {
                    use ed25519_dalek::Verifier as _;
                    key.verify(message, &signature).is_ok()
                };
                Err(if non_strict {
                    VerifyError::Ed25519NotStrict
                } else {
                    VerifyError::Invalid
                })
            }
            KeyInner::P256(raw) => {
                if bytes[32..] > P256_HALF_ORDER[..] {
                    return Err(VerifyError::NonCanonical);
                }
                ring::signature::UnparsedPublicKey::new(
                    &ring::signature::ECDSA_P256_SHA256_FIXED,
                    &raw[..],
                )
                .verify(message, bytes)
                .map_err(|_| VerifyError::Invalid)
            }
        }
    }

    /// Verify a signature that names its algorithm: the name must equal this
    /// key's algorithm.
    pub fn verify_tagged(
        &self,
        message: &[u8],
        signature: &TaggedSignature,
    ) -> Result<(), VerifyError> {
        if signature.algorithm != self.algorithm() {
            return Err(VerifyError::AlgorithmMismatch {
                key: self.algorithm(),
                signature: signature.algorithm,
            });
        }
        self.verify(message, &signature.signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_tagged_string())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_tagged_string())
    }
}

/// Whether 65 uncompressed bytes are a point on P-256, by ring's own public
/// key validation (an ephemeral ECDH against the point, whose result is
/// discarded): ring offers no other public check, and no curve arithmetic is
/// written here. `None` when no ephemeral key could be drawn.
fn p256_point_is_valid(raw: &[u8; P256_KEY_LEN]) -> Option<bool> {
    use ring::agreement;
    let rng = ring::rand::SystemRandom::new();
    let ephemeral = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).ok()?;
    let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &raw[..]);
    Some(agreement::agree_ephemeral(ephemeral, &peer, |_| ()).is_ok())
}

/// A signature's bytes: Ed25519, or P-256 as fixed-length `r || s`. It does
/// not say which algorithm or how long it must be; the key it is verified
/// with does.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeySignature(Vec<u8>);

impl KeySignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignatureParseError> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
            return Err(SignatureParseError::Length { found: bytes.len() });
        }
        Ok(KeySignature(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A signature carried as standard padded base64, untagged.
    pub fn from_base64(encoded: &str) -> Result<Self, SignatureParseError> {
        if encoded.len() > MAX_SIGNATURE_BYTES.div_ceil(3) * 4 {
            return Err(SignatureParseError::Length {
                found: encoded.len() / 4 * 3,
            });
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| SignatureParseError::Base64)?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for KeySignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KeySignature({})",
            base64::engine::general_purpose::STANDARD.encode(&self.0)
        )
    }
}

/// A signature carried as `<algorithm>:<base64>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedSignature {
    pub algorithm: KeyAlgorithm,
    pub signature: KeySignature,
}

impl TaggedSignature {
    pub fn parse(text: &str) -> Result<Self, SignatureParseError> {
        let (tag, encoded) = text
            .split_once(':')
            .ok_or(SignatureParseError::MissingTag)?;
        let algorithm =
            KeyAlgorithm::from_tag(tag).ok_or_else(|| SignatureParseError::UnknownAlgorithm {
                tag: tag.chars().take(MAX_ECHOED_TAG).collect(),
            })?;
        if encoded.len() > MAX_SIGNATURE_BYTES.div_ceil(3) * 4 {
            return Err(SignatureParseError::Length {
                found: encoded.len() / 4 * 3,
            });
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| SignatureParseError::Base64)?;
        Ok(TaggedSignature {
            algorithm,
            signature: KeySignature::from_bytes(&bytes)?,
        })
    }

    /// Parse `ed25519:<base64>`, refusing any other algorithm, and give the
    /// signature. For the places that admit Ed25519 only.
    pub fn parse_ed25519(text: &str) -> Result<KeySignature, SignatureParseError> {
        let tagged = Self::parse(text)?;
        if tagged.algorithm != KeyAlgorithm::Ed25519 {
            return Err(SignatureParseError::UnknownAlgorithm {
                tag: tagged.algorithm.tag().to_string(),
            });
        }
        Ok(tagged.signature)
    }

    pub fn to_tagged_string(&self) -> String {
        format!(
            "{}:{}",
            self.algorithm.tag(),
            base64::engine::general_purpose::STANDARD.encode(self.signature.as_bytes())
        )
    }
}

/// A key fingerprint: 32 digest bytes, rendered as 64 lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

/// A fingerprint string that is not 64 lowercase hex characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FingerprintParseError;

impl FingerprintParseError {
    pub const fn code(&self) -> &'static str {
        "fingerprint_malformed"
    }
}

impl fmt::Display for FingerprintParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fingerprint is not 64 lowercase hex characters")
    }
}

impl std::error::Error for FingerprintParseError {}

impl Fingerprint {
    pub fn parse(text: &str) -> Result<Self, FingerprintParseError> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(FingerprintParseError);
        }
        let mut out = [0u8; 32];
        for (i, pair) in bytes.chunks_exact(2).enumerate() {
            out[i] = (lower_hex_value(pair[0])? << 4) | lower_hex_value(pair[1])?;
        }
        Ok(Fingerprint(out))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

fn lower_hex_value(byte: u8) -> Result<u8, FingerprintParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(FingerprintParseError),
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    };

    const MESSAGE: &[u8] = b"one key path";

    /// The P-256 group order n, big-endian.
    const P256_ORDER: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];

    fn ed25519_pair() -> (ed25519_dalek::SigningKey, PublicKey) {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let public = PublicKey::from_ed25519(signing.verifying_key()).unwrap();
        (signing, public)
    }

    fn p256_pair(rng: &SystemRandom) -> (EcdsaKeyPair, PublicKey) {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), rng)
            .unwrap();
        let public = PublicKey::from_raw(KeyAlgorithm::P256, pair.public_key().as_ref()).unwrap();
        (pair, public)
    }

    fn p256_sign(pair: &EcdsaKeyPair, rng: &SystemRandom) -> KeySignature {
        KeySignature::from_bytes(pair.sign(rng, MESSAGE).unwrap().as_ref()).unwrap()
    }

    fn negate_s(signature: &KeySignature) -> KeySignature {
        let mut bytes: [u8; 64] = signature.as_bytes().try_into().unwrap();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut digit = P256_ORDER[i] as i16 - bytes[32 + i] as i16 - borrow;
            borrow = i16::from(digit < 0);
            if digit < 0 {
                digit += 256;
            }
            bytes[32 + i] = digit as u8;
        }
        KeySignature::from_bytes(&bytes).unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn both_tags_round_trip_through_parse() {
        let (_, ed) = ed25519_pair();
        let parsed = PublicKey::parse(&ed.to_tagged_string()).unwrap();
        assert_eq!(parsed, ed);
        assert_eq!(parsed.algorithm(), KeyAlgorithm::Ed25519);
        assert!(ed.to_tagged_string().starts_with("ed25519:"));

        let rng = SystemRandom::new();
        let (_, p) = p256_pair(&rng);
        let parsed = PublicKey::parse(&p.to_tagged_string()).unwrap();
        assert_eq!(parsed, p);
        assert_eq!(parsed.algorithm(), KeyAlgorithm::P256);
        assert!(p.to_tagged_string().starts_with("p256:"));
        assert_eq!(p.raw_bytes().len(), 65);
    }

    #[test]
    fn an_unknown_or_missing_tag_is_refused_typed() {
        let unknown = PublicKey::parse(&format!("rsa:{}", b64(&[1u8; 32]))).unwrap_err();
        assert_eq!(
            unknown,
            KeyParseError::UnknownAlgorithm {
                tag: "rsa".to_string()
            }
        );
        assert_eq!(unknown.code(), "key_algorithm_unknown");
        let long_tag = "x".repeat(500);
        match PublicKey::parse(&format!("{long_tag}:AAAA")).unwrap_err() {
            KeyParseError::UnknownAlgorithm { tag } => assert_eq!(tag.len(), MAX_ECHOED_TAG),
            other => panic!("unexpected {other:?}"),
        }
        let missing = PublicKey::parse(&b64(&[1u8; 32])).unwrap_err();
        assert_eq!(missing, KeyParseError::MissingTag);
        assert_eq!(missing.code(), "key_malformed");
    }

    #[test]
    fn wrong_lengths_and_bad_base64_are_refused_per_algorithm() {
        assert_eq!(
            PublicKey::parse(&format!("ed25519:{}", b64(&[7u8; 31]))).unwrap_err(),
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::Ed25519,
                reason: MalformedKey::Length {
                    expected: 32,
                    found: 31
                }
            }
        );
        let mut point = [9u8; 65];
        point[0] = 0x04;
        assert_eq!(
            PublicKey::parse(&format!("p256:{}", b64(&point[..64]))).unwrap_err(),
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::P256,
                reason: MalformedKey::Length {
                    expected: 65,
                    found: 64
                }
            }
        );
        assert_eq!(
            PublicKey::parse("ed25519:not base64!").unwrap_err(),
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::Ed25519,
                reason: MalformedKey::Base64
            }
        );
        point[0] = 0x05;
        assert_eq!(
            PublicKey::parse(&format!("p256:{}", b64(&point))).unwrap_err(),
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::P256,
                reason: MalformedKey::NotUncompressedPoint
            }
        );
    }

    #[test]
    fn a_compressed_p256_point_is_refused_as_malformed() {
        let rng = SystemRandom::new();
        let (_, p) = p256_pair(&rng);
        let raw = p.raw_bytes();
        let mut compressed = vec![if raw[64] & 1 == 1 { 0x03 } else { 0x02 }];
        compressed.extend_from_slice(&raw[1..33]);
        let refused = PublicKey::parse(&format!("p256:{}", b64(&compressed))).unwrap_err();
        assert_eq!(
            refused,
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::P256,
                reason: MalformedKey::CompressedPoint
            }
        );
        assert_eq!(refused.code(), "key_malformed");
    }

    #[test]
    fn a_small_order_ed25519_key_is_refused_at_parse() {
        // The identity point (y = 1) has order one.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            PublicKey::parse(&format!("ed25519:{}", b64(&identity))).unwrap_err(),
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::Ed25519,
                reason: MalformedKey::SmallOrder
            }
        );
    }

    #[test]
    fn ed25519_signatures_verify_and_a_changed_message_does_not() {
        use ed25519_dalek::Signer as _;
        let (signing, public) = ed25519_pair();
        let signature = KeySignature::from_bytes(&signing.sign(MESSAGE).to_bytes()).unwrap();
        assert_eq!(public.verify(MESSAGE, &signature), Ok(()));
        assert_eq!(
            public.verify(b"another message", &signature),
            Err(VerifyError::Invalid)
        );
    }

    /// The Ed25519 group order L, as little-endian 64-bit limbs with one
    /// spare limb of headroom.
    const ED25519_ORDER: [u64; 5] = [
        0x5812_631a_5cf5_d3ed,
        0x14de_f9de_a2f7_9cd6,
        0,
        0x1000_0000_0000_0000,
        0,
    ];

    fn limbs_ge(a: &[u64; 5], b: &[u64; 5]) -> bool {
        for i in (0..5).rev() {
            if a[i] != b[i] {
                return a[i] > b[i];
            }
        }
        true
    }

    /// (a + b) mod L for a, b < L.
    fn add_mod_order(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
        let mut sum = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..5 {
            let total = a[i] as u128 + b[i] as u128 + carry;
            sum[i] = total as u64;
            carry = total >> 64;
        }
        if limbs_ge(&sum, &ED25519_ORDER) {
            let mut borrow = 0i128;
            for i in 0..5 {
                let mut digit = sum[i] as i128 - ED25519_ORDER[i] as i128 - borrow;
                borrow = i128::from(digit < 0);
                if digit < 0 {
                    digit += 1i128 << 64;
                }
                sum[i] = digit as u64;
            }
        }
        sum
    }

    /// A little-endian integer of any length, reduced mod L bit by bit.
    fn reduce_order(le: &[u8]) -> [u64; 5] {
        let one = [1, 0, 0, 0, 0];
        let mut r = [0u64; 5];
        for byte in le.iter().rev() {
            for bit in (0..8).rev() {
                r = add_mod_order(&r, &r);
                if (byte >> bit) & 1 == 1 {
                    r = add_mod_order(&r, &one);
                }
            }
        }
        r
    }

    fn mul_mod_order(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
        let mut r = [0u64; 5];
        for i in (0..5).rev() {
            for bit in (0..64).rev() {
                r = add_mod_order(&r, &r);
                if (b[i] >> bit) & 1 == 1 {
                    r = add_mod_order(&r, a);
                }
            }
        }
        r
    }

    fn order_to_le32(value: &[u64; 5]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&value[i].to_le_bytes());
        }
        out
    }

    /// The key from seed `[7; 32]` and a signature over `message` that the
    /// cofactorless non-strict check accepts and the strict check refuses:
    /// R is the identity point (small order) and s = H(R || A || M) * a, so
    /// [s]B - [H]A equals R exactly.
    pub(crate) fn non_strict_only_signature(message: &[u8]) -> (PublicKey, [u8; 64]) {
        let seed = [7u8; 32];
        let (_, public) = ed25519_pair();
        let expanded = sha2::Sha512::digest(seed);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&expanded[..32]);
        secret[0] &= 248;
        secret[31] &= 127;
        secret[31] |= 64;
        let mut r_identity = [0u8; 32];
        r_identity[0] = 1;
        let mut hasher = sha2::Sha512::new();
        hasher.update(r_identity);
        hasher.update(public.raw_bytes());
        hasher.update(message);
        let challenge = reduce_order(&hasher.finalize());
        let s = mul_mod_order(&challenge, &reduce_order(&secret));
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&r_identity);
        bytes[32..].copy_from_slice(&order_to_le32(&s));
        (public, bytes)
    }

    #[test]
    #[allow(clippy::disallowed_methods)] // shows the library's plain check accepts it
    fn an_ed25519_signature_valid_only_non_strictly_gets_its_own_code() {
        let (public, bytes) = non_strict_only_signature(MESSAGE);
        let signature = KeySignature::from_bytes(&bytes).unwrap();

        use ed25519_dalek::Verifier as _;
        let library = ed25519_dalek::Signature::from_bytes(&bytes);
        assert!(
            public
                .as_ed25519()
                .unwrap()
                .verify(MESSAGE, &library)
                .is_ok()
        );
        let refused = public.verify(MESSAGE, &signature).unwrap_err();
        assert_eq!(refused, VerifyError::Ed25519NotStrict);
        assert_eq!(refused.code(), "ed25519_signature_not_strict");
    }

    #[test]
    fn a_p256_fixed_signature_verifies() {
        let rng = SystemRandom::new();
        let (pair, public) = p256_pair(&rng);
        let signature = p256_sign(&pair, &rng);
        let canonical = if signature.as_bytes()[32..] > P256_HALF_ORDER[..] {
            negate_s(&signature)
        } else {
            signature
        };
        assert_eq!(public.verify(MESSAGE, &canonical), Ok(()));
        assert_eq!(
            public.verify(b"another message", &canonical),
            Err(VerifyError::Invalid)
        );
    }

    #[test]
    fn a_high_s_p256_signature_is_refused_as_non_canonical() {
        let rng = SystemRandom::new();
        let (pair, public) = p256_pair(&rng);
        let signature = p256_sign(&pair, &rng);
        let high = if signature.as_bytes()[32..] > P256_HALF_ORDER[..] {
            signature
        } else {
            negate_s(&signature)
        };
        let refused = public.verify(MESSAGE, &high).unwrap_err();
        assert_eq!(refused, VerifyError::NonCanonical);
        assert_eq!(refused.code(), "signature_non_canonical");
    }

    #[test]
    fn a_der_signature_is_refused_by_length_at_verify() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let public = PublicKey::from_raw(KeyAlgorithm::P256, pair.public_key().as_ref()).unwrap();
        let der = KeySignature::from_bytes(pair.sign(&rng, MESSAGE).unwrap().as_ref()).unwrap();
        let refused = public.verify(MESSAGE, &der).unwrap_err();
        assert!(matches!(
            refused,
            VerifyError::Malformed {
                algorithm: KeyAlgorithm::P256,
                expected: 64,
                ..
            }
        ));
        assert_eq!(refused.code(), "signature_malformed");
    }

    #[test]
    fn signatures_of_any_bounded_length_parse_and_are_judged_by_the_key() {
        let (_, ed) = ed25519_pair();
        let long = KeySignature::from_bytes(&[1u8; 3309]).unwrap();
        assert_eq!(long.as_bytes().len(), 3309);
        assert_eq!(
            ed.verify(MESSAGE, &long),
            Err(VerifyError::Malformed {
                algorithm: KeyAlgorithm::Ed25519,
                expected: 64,
                found: 3309
            })
        );
        assert!(KeySignature::from_bytes(&[]).is_err());
        assert!(KeySignature::from_bytes(&vec![1u8; MAX_SIGNATURE_BYTES + 1]).is_err());
    }

    #[test]
    fn an_untagged_base64_signature_reads_and_bad_base64_is_refused() {
        let encoded = b64(&[3u8; 64]);
        assert_eq!(
            KeySignature::from_base64(&encoded).unwrap().as_bytes(),
            &[3u8; 64]
        );
        assert_eq!(
            KeySignature::from_base64("not base64!").unwrap_err(),
            SignatureParseError::Base64
        );
        assert!(matches!(
            KeySignature::from_base64(&"A".repeat(MAX_SIGNATURE_BYTES * 2)),
            Err(SignatureParseError::Length { .. })
        ));
    }

    #[test]
    fn a_65_byte_p256_key_that_is_not_a_curve_point_is_refused_at_parse() {
        let mut not_a_point = [0u8; 65];
        not_a_point[0] = 0x04;
        not_a_point[64] = 1;
        let refused = PublicKey::parse(&format!("p256:{}", b64(&not_a_point))).unwrap_err();
        assert_eq!(
            refused,
            KeyParseError::Malformed {
                algorithm: KeyAlgorithm::P256,
                reason: MalformedKey::NotAPoint
            }
        );
        assert_eq!(refused.code(), "key_malformed");
    }

    #[test]
    fn a_signature_tagged_for_the_other_algorithm_is_refused() {
        let rng = SystemRandom::new();
        let (pair, p256) = p256_pair(&rng);
        let signature = p256_sign(&pair, &rng);
        let named_ed25519 = TaggedSignature {
            algorithm: KeyAlgorithm::Ed25519,
            signature,
        };
        assert_eq!(
            p256.verify_tagged(MESSAGE, &named_ed25519),
            Err(VerifyError::AlgorithmMismatch {
                key: KeyAlgorithm::P256,
                signature: KeyAlgorithm::Ed25519
            })
        );

        use ed25519_dalek::Signer as _;
        let (signing, ed) = ed25519_pair();
        let named_p256 = TaggedSignature {
            algorithm: KeyAlgorithm::P256,
            signature: KeySignature::from_bytes(&signing.sign(MESSAGE).to_bytes()).unwrap(),
        };
        assert_eq!(
            ed.verify_tagged(MESSAGE, &named_p256).unwrap_err().code(),
            "signature_algorithm_mismatch"
        );
        let named_right = TaggedSignature::parse(
            &TaggedSignature {
                algorithm: KeyAlgorithm::Ed25519,
                ..named_p256
            }
            .to_tagged_string(),
        )
        .unwrap();
        assert_eq!(ed.verify_tagged(MESSAGE, &named_right), Ok(()));
    }

    #[test]
    fn a_role_that_admits_only_ed25519_refuses_a_p256_key_typed() {
        let rng = SystemRandom::new();
        let (_, p256) = p256_pair(&rng);
        let refused = p256
            .require(&[KeyAlgorithm::Ed25519], "operator")
            .unwrap_err();
        assert_eq!(
            refused,
            KeyNotAdmitted {
                role: "operator".to_string(),
                algorithm: KeyAlgorithm::P256
            }
        );
        assert_eq!(refused.code(), "key_algorithm_not_admitted_for_role");
        let (_, ed) = ed25519_pair();
        assert!(ed.require(&[KeyAlgorithm::Ed25519], "operator").is_ok());
    }

    #[test]
    fn an_ed25519_fingerprint_is_unchanged_and_tags_separate_equal_bytes() {
        let (_, ed) = ed25519_pair();
        let today = crate::crypto::raw_fingerprint(ed.as_ed25519().unwrap());
        assert_eq!(ed.fingerprint().to_hex(), today);
        assert_eq!(Fingerprint::parse(&today).unwrap(), ed.fingerprint());

        // The same leading bytes read as each algorithm's raw key never share a
        // fingerprint: the P-256 digest covers its tag.
        let rng = SystemRandom::new();
        let (_, p256) = p256_pair(&rng);
        let untagged: [u8; 32] = sha2::Sha256::digest(p256.raw_bytes()).into();
        assert_ne!(p256.fingerprint().as_bytes(), &untagged);
        let mut tagged = b"p256:".to_vec();
        tagged.extend_from_slice(p256.raw_bytes());
        let expected: [u8; 32] = sha2::Sha256::digest(&tagged).into();
        assert_eq!(p256.fingerprint().as_bytes(), &expected);
        assert_eq!(p256.fingerprint().to_hex().len(), 64);
    }

    #[test]
    fn fingerprint_parse_takes_only_64_lowercase_hex() {
        assert!(Fingerprint::parse(&"a".repeat(64)).is_ok());
        assert!(Fingerprint::parse(&"A".repeat(64)).is_err());
        assert!(Fingerprint::parse(&"a".repeat(63)).is_err());
        assert!(Fingerprint::parse(&"g".repeat(64)).is_err());
        assert_eq!(
            Fingerprint::parse("").unwrap_err().code(),
            "fingerprint_malformed"
        );
    }
}
