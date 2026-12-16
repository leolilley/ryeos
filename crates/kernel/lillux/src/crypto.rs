//! Crypto re-exports. All crates use these instead of importing ed25519_dalek directly.

use anyhow::Context;
use rand::RngCore as _;
pub mod agreement;
pub mod key;
pub mod roles;
mod signing;

pub use key::{Fingerprint, KeyAlgorithm, KeySignature, PublicKey, TaggedSignature};
pub use roles::{
    KEY_ROLES, KeyRoleEntry, RoleKeyRefusal, admit_key, admit_key_in, admit_tagged,
    admit_tagged_in, admitted_algorithms, admitted_algorithms_in, require_role, role,
};
pub use signing::Ed25519SigningKey;

/// Verify a library Ed25519 signature with a library key through the one
/// strict path, [`PublicKey::verify`]: a small-order key, a small-order or
/// non-canonical R and a non-canonical s are refused, and a signature only
/// the non-strict rules accept is refused `ed25519_signature_not_strict`.
pub fn verify_ed25519(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), key::VerifyError> {
    let public = PublicKey::from_ed25519(*verifying_key).map_err(|_| key::VerifyError::Invalid)?;
    let signature = KeySignature::from_bytes(&signature.to_bytes()).map_err(|_| {
        key::VerifyError::Malformed {
            algorithm: KeyAlgorithm::Ed25519,
            expected: 64,
            found: 64,
        }
    })?;
    public.verify(message, &signature)
}

/// Fallible entropy acquisition for protocol-library integrations.
pub fn fill_random_bytes(bytes: &mut [u8]) -> anyhow::Result<()> {
    rand::rngs::OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| anyhow::anyhow!("host entropy acquisition failed"))
}

pub use ed25519_dalek::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
};
pub use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Generate an Ed25519 signing key from the platform CSPRNG. Entropy source
/// selection stays inside Lillux rather than leaking OS mechanics to callers.
pub fn generate_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::generate()
}

/// The raw library key from the platform CSPRNG, for [`Ed25519SigningKey`] only.
pub(crate) fn generate_raw_signing_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

/// The Ed25519 signing key a stored 32-byte seed names.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(seed)
}

/// Fill a fixed-size value from the platform CSPRNG.
///
/// Callers consume typed random material without selecting an operating-
/// system entropy source or importing a platform RNG directly. This is for
/// unguessable nonces and local endpoint names; protocols remain responsible
/// for domain-separating or hashing the returned bytes before publication.
pub fn generate_random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Owner token for the temporary behind a signing-key publication.
pub const SIGNING_KEY_TEMP_PURPOSE: crate::TempPurpose = crate::TempPurpose::new("signing-key");

/// Generate and create one private signing-key file without following links
/// or replacing an incumbent pathname.
pub fn create_signing_key(path: &std::path::Path) -> anyhow::Result<Ed25519SigningKey> {
    let parent_path = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("signing key path has no parent: {}", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("signing key path has no filename: {}", path.display()))?;
    let parent = crate::PinnedDirectory::open_or_create(parent_path)
        .with_context(|| format!("pin signing key parent {}", parent_path.display()))?;
    let signing_key = generate_signing_key();
    let pem = signing_key
        .to_pkcs8_pem()
        .context("failed to serialize signing key")?;
    parent
        .atomic_write_if_same(name, None, pem.as_bytes(), 0o600, SIGNING_KEY_TEMP_PURPOSE)
        .with_context(|| format!("create signing key {}", path.display()))?;
    Ok(signing_key)
}

/// Load a signing key from a PEM file.
pub fn load_signing_key(path: &std::path::Path) -> anyhow::Result<Ed25519SigningKey> {
    let bytes = crate::read_regular_file_bounded_no_follow(path, 64 * 1024)
        .with_context(|| format!("failed to read signing key: {}", path.display()))?;
    signing_key_from_pem_bytes(&bytes, path)
}

/// Decode a PKCS#8 PEM signing key from bytes a caller already read, so a
/// caller that inspected the file once does not open it a second time.
pub fn signing_key_from_pem_bytes(
    bytes: &[u8],
    path: &std::path::Path,
) -> anyhow::Result<Ed25519SigningKey> {
    let pem = std::str::from_utf8(bytes)
        .with_context(|| format!("signing key is not UTF-8: {}", path.display()))?;
    Ed25519SigningKey::from_pkcs8_pem(pem)
        .with_context(|| format!("failed to decode signing key: {}", path.display()))
}

/// Load a signing key from one exact pinned regular-file authority.
pub fn load_signing_key_from_pinned_file(
    file: &crate::PinnedRegularFile,
) -> anyhow::Result<Ed25519SigningKey> {
    let observation = file
        .observation()
        .context("observe signing-key descriptor")?;
    let bytes = file
        .read_stable_bounded(&observation, 64 * 1024)
        .context("read stable signing-key descriptor")?;
    let pem = std::str::from_utf8(&bytes).context("signing key is not UTF-8")?;
    Ed25519SigningKey::from_pkcs8_pem(pem).context("failed to decode signing key")
}

/// The fingerprint of a library key, for Lillux's own code that still holds one.
pub(crate) fn raw_fingerprint(key: &VerifyingKey) -> String {
    crate::sha256_hex(key.as_bytes())
}

/// Compute the fingerprint (SHA256 hex) of a verifying key.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint().to_hex()
}

/// HMAC-SHA256 of `message` under `key`, rendered as lowercase hex.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<sha2::Sha256>>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(message);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::key::tests::non_strict_only_signature;
    use super::*;

    #[test]
    fn verify_ed25519_refuses_a_small_order_key() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let small = VerifyingKey::from_bytes(&identity).expect("the identity point decodes");
        let signature = Signature::from_bytes(&[0u8; 64]);
        assert!(verify_ed25519(&small, b"message", &signature).is_err());
    }

    #[test]
    fn verify_ed25519_refuses_a_non_strict_only_signature_typed() {
        let (public, bytes) = non_strict_only_signature(b"message");
        let library = public.as_ed25519().copied().unwrap();
        let refused =
            verify_ed25519(&library, b"message", &Signature::from_bytes(&bytes)).unwrap_err();
        assert_eq!(refused.code(), "ed25519_signature_not_strict");
    }

    #[test]
    fn verify_ed25519_refuses_a_non_canonical_r() {
        // R as y = p + 1, the non-canonical encoding of y = 1 (the identity).
        let (public, mut bytes) = non_strict_only_signature(b"message");
        bytes[0] = 0xee;
        for byte in &mut bytes[1..31] {
            *byte = 0xff;
        }
        bytes[31] = 0x7f;
        let library = public.as_ed25519().copied().unwrap();
        assert!(verify_ed25519(&library, b"message", &Signature::from_bytes(&bytes)).is_err());
    }

    #[test]
    fn verify_ed25519_accepts_an_honest_signature() {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let signature = signing.sign(b"message");
        assert_eq!(
            verify_ed25519(&signing.verifying_key(), b"message", &signature),
            Ok(())
        );
    }
    #[test]
    fn hmac_sha256_hex_matches_rfc_4231_test_case_2() {
        assert_eq!(
            super::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
