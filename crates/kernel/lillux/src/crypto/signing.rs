//! The one signing-key type crates outside Lillux hold: an Ed25519 key for any
//! role that signs (node, operator, publisher, client, member). It is opaque:
//! its secret never leaves except as a PKCS#8 PEM written by Lillux's private
//! store, it prints only its fingerprint, it cannot be serialized, and it is
//! zeroed when dropped.

use std::fmt;

use super::key::{Fingerprint, KeySignature, PublicKey};

/// An Ed25519 signing key. No node holds a P-256 private key, so there is no
/// other algorithm here. A copy is the same key and is zeroed on drop too.
#[derive(Clone)]
pub struct Ed25519SigningKey(ed25519_dalek::SigningKey);

impl Ed25519SigningKey {
    /// A new key from the platform CSPRNG.
    pub fn generate() -> Self {
        Ed25519SigningKey(super::generate_raw_signing_key())
    }

    /// The key a 32-byte seed names: the same key the library derives from
    /// the same bytes, so stored and fixed-seed keys keep their identity.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Ed25519SigningKey(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The 32-byte seed, for the one reader that hands this key to a child
    /// process it started. The seed is the whole secret: zeroed on drop, and
    /// every caller is a named secret reader of the X-120b key-reader list.
    pub fn expose_seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_ed25519(self.0.verifying_key())
            .expect("a key derived from a secret scalar is never of small order")
    }

    /// The fingerprint of the public key.
    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint()
    }

    /// Sign `message`. Ed25519 signing is deterministic.
    pub fn sign(&self, message: &[u8]) -> KeySignature {
        use ed25519_dalek::Signer as _;
        KeySignature::from_bytes(&self.0.sign(message).to_bytes())
            .expect("an Ed25519 signature is 64 bytes")
    }

    /// The PKCS#8 PEM text, for Lillux's private key store only.
    pub fn to_pkcs8_pem(&self) -> anyhow::Result<zeroize::Zeroizing<String>> {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let pem = self
            .0
            .to_pkcs8_pem(Default::default())
            .map_err(|error| anyhow::anyhow!("failed to serialize signing key: {error}"))?;
        Ok(zeroize::Zeroizing::new(pem.to_string()))
    }

    /// The PKCS#8 DER bytes, for a library that loads a key in that form (the
    /// loopback TLS provider) or a child process handed the key: the same
    /// secret as the PEM, zeroed on drop.
    pub fn to_pkcs8_der(&self) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let der = self
            .0
            .to_pkcs8_der()
            .map_err(|error| anyhow::anyhow!("failed to serialize signing key: {error}"))?;
        Ok(zeroize::Zeroizing::new(der.as_bytes().to_vec()))
    }

    /// A key from PKCS#8 PEM text.
    pub fn from_pkcs8_pem(pem: &str) -> anyhow::Result<Self> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        ed25519_dalek::SigningKey::from_pkcs8_pem(pem)
            .map(Ed25519SigningKey)
            .map_err(|error| anyhow::anyhow!("failed to decode signing key: {error}"))
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519SigningKey({})", self.fingerprint())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 section 7.1, TEST 1: empty message.
    #[test]
    fn rfc_8032_test_1_key_and_signature() {
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let key = Ed25519SigningKey::from_seed(&seed);
        assert_eq!(
            key.public_key().raw_bytes(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").as_slice()
        );
        let signature = key.sign(b"");
        assert_eq!(
            signature.as_bytes(),
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
            .as_slice()
        );
        assert_eq!(key.public_key().verify(b"", &signature), Ok(()));
    }

    #[test]
    fn a_fixed_seed_gives_the_same_key_and_signature_as_the_library_today() {
        use ed25519_dalek::Signer as _;
        let library = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let key = Ed25519SigningKey::from_seed(&[7u8; 32]);
        assert_eq!(
            key.public_key().raw_bytes(),
            library.verifying_key().as_bytes()
        );
        assert_eq!(
            key.sign(b"same bytes").as_bytes(),
            library.sign(b"same bytes").to_bytes().as_slice()
        );
        assert_eq!(
            key.fingerprint().to_hex(),
            super::super::raw_fingerprint(&library.verifying_key())
        );
    }

    #[test]
    fn a_pem_written_by_the_library_today_loads_unchanged() {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let library = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pem = library.to_pkcs8_pem(Default::default()).unwrap();
        let key = Ed25519SigningKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(
            key.public_key().raw_bytes(),
            library.verifying_key().as_bytes()
        );
        let again = Ed25519SigningKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
    }

    #[test]
    fn debug_shows_only_the_fingerprint() {
        let key = Ed25519SigningKey::from_seed(&[3u8; 32]);
        let shown = format!("{key:?}");
        assert_eq!(shown, format!("Ed25519SigningKey({})", key.fingerprint()));
        let seed_hex: String = [3u8; 32].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&seed_hex));
    }

    #[test]
    fn the_secret_is_zeroed_on_drop() {
        fn zeroizes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroizes_on_drop::<ed25519_dalek::SigningKey>();
    }
}
