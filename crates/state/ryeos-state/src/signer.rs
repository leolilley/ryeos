//! Signer trait for chain head refs.
//!
//! The crate doesn't hold the signing key. The daemon passes a signer
//! that implements this trait. The signing key never leaves daemon memory.

/// Trait for signing chain head refs.
///
/// Implementations must be `Send + Sync` so they can be used across
/// threads in the daemon.
pub trait Signer: Send + Sync {
    /// Sign the given data bytes, returning the raw signature bytes.
    fn sign(&self, data: &[u8]) -> Vec<u8>;

    /// Return the fingerprint of the signing key (e.g. SHA-256 of the
    /// public key in hex).
    fn fingerprint(&self) -> &str;

    /// Return the public key corresponding to the private signing authority.
    /// Authoritative writers use this to prove both fingerprint consistency
    /// and membership in the StateDb-owned trust store before publication.
    fn verifying_key(&self) -> lillux::crypto::PublicKey;
}

/// Prove that a prospective authoritative writer owns the exact key admitted
/// under its declared fingerprint. Checking the fingerprint alone would not
/// prove possession of the trusted private key.
pub fn ensure_signer_trusted(
    signer: &dyn Signer,
    trust_store: &crate::refs::TrustStore,
) -> anyhow::Result<()> {
    let verifying_key = signer.verifying_key();
    let actual_fingerprint = verifying_key.fingerprint().to_hex();
    if signer.fingerprint() != actual_fingerprint {
        anyhow::bail!(
            "signer fingerprint/key mismatch: declared {}, actual {}",
            signer.fingerprint(),
            actual_fingerprint,
        );
    }
    let trusted = trust_store
        .get(signer.fingerprint())
        .ok_or_else(|| anyhow::anyhow!("signer {} is not trusted", signer.fingerprint()))?;
    if trusted.as_bytes().as_slice() != verifying_key.raw_bytes() {
        anyhow::bail!(
            "signer key does not match trusted key for {}",
            signer.fingerprint()
        );
    }
    Ok(())
}

/// Deterministic test signer with real Ed25519 cryptography.
///
/// Only available in test builds or to explicitly opted-in composed test
/// harnesses. Uses a fixed seed (all 42s) to generate a deterministic keypair.
/// Produces real Ed25519 signatures that can be verified using the contained
/// public key.
#[cfg(any(test, feature = "test-support"))]
pub struct TestSigner {
    signing_key: lillux::crypto::SigningKey,
    fingerprint: String,
}

#[cfg(any(test, feature = "test-support"))]
impl TestSigner {
    /// Create a new test signer with a deterministic keypair.
    pub fn new() -> Self {
        // Deterministic seed: 32 bytes of 42
        let seed = [42u8; 32];
        let signing_key = lillux::crypto::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let fingerprint = lillux::sha256_hex(verifying_key.as_bytes());

        Self {
            signing_key,
            fingerprint,
        }
    }

    /// Get the verifying key for signature verification.
    pub fn verifying_key(&self) -> lillux::crypto::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Create a test signer with a custom fingerprint (for testing fingerprint mismatches).
    pub fn with_fingerprint(fingerprint: impl Into<String>) -> Self {
        let mut signer = Self::new();
        signer.fingerprint = fingerprint.into();
        signer
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Signer for TestSigner {
    fn sign(&self, data: &[u8]) -> Vec<u8> {
        use lillux::crypto::Signer as Ed25519Signer;
        self.signing_key.sign(data).to_bytes().to_vec()
    }

    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn verifying_key(&self) -> lillux::crypto::PublicKey {
        lillux::crypto::PublicKey::from_ed25519(self.signing_key.verifying_key())
            .expect("a verifying key derived from a signing key is a valid public key")
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Default for TestSigner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signer_produces_valid_signatures() {
        let signer = TestSigner::new();
        let data = b"hello world";
        let sig = signer.sign(data);

        // Verify the signature using the public key
        let verifying_key = signer.verifying_key();
        let signature =
            lillux::crypto::Signature::from_bytes(&sig.as_slice()[..64].try_into().unwrap());
        assert!(
            lillux::crypto::verify_ed25519(&verifying_key, data, &signature).is_ok(),
            "Signature must be valid"
        );
    }

    #[test]
    fn test_signer_fingerprint_is_stable() {
        let signer1 = TestSigner::new();
        let signer2 = TestSigner::new();
        assert_eq!(
            signer1.fingerprint(),
            signer2.fingerprint(),
            "Deterministic signers should have identical fingerprints"
        );
    }

    #[test]
    fn test_signer_custom_fingerprint() {
        let signer = TestSigner::with_fingerprint("custom-fp");
        assert_eq!(signer.fingerprint(), "custom-fp");
    }

    #[test]
    fn test_signer_default() {
        let signer = TestSigner::default();
        let signer2 = TestSigner::new();
        assert_eq!(signer.fingerprint(), signer2.fingerprint());
    }

    #[test]
    fn test_signer_signatures_are_deterministic() {
        let signer = TestSigner::new();
        let data = b"test data";
        let sig1 = signer.sign(data);
        let sig2 = signer.sign(data);
        assert_eq!(sig1, sig2, "Same data should produce same signature");
    }

    #[test]
    fn test_signer_different_data_different_signatures() {
        let signer = TestSigner::new();
        let sig1 = signer.sign(b"data1");
        let sig2 = signer.sign(b"data2");
        assert_ne!(
            sig1, sig2,
            "Different data should produce different signatures"
        );
    }
}
