//! The one signing-key type crates outside Lillux hold: an Ed25519 key for any
//! role that signs (node, operator, publisher, client, member). It is opaque:
//! its secret never leaves except as a PKCS#8 PEM written by Lillux's private
//! store, it prints only its fingerprint, it cannot be serialized, and it is
//! zeroed when dropped.

use std::fmt;

use super::key::{Fingerprint, KeySignature, PublicKey};

/// An Ed25519 signing key. No node holds a P-256 private key, so there is no
/// other algorithm here.
pub struct Ed25519SigningKey(ed25519_dalek::SigningKey);

impl Ed25519SigningKey {
    /// A new key from the platform CSPRNG.
    pub fn generate() -> Self {
        Ed25519SigningKey(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng))
    }

    /// The key a 32-byte seed names: the same key the library derives from
    /// the same bytes, so stored and fixed-seed keys keep their identity.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Ed25519SigningKey(ed25519_dalek::SigningKey::from_bytes(seed))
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

    /// The PKCS#8 DER bytes, for the guest-wire verifier's loopback TLS leaf
    /// only: the TLS stack takes a private key as PKCS#8 DER. The bytes are
    /// the PEM body of [`Self::to_pkcs8_pem`] decoded, and are zeroed when
    /// dropped.
    pub fn to_pkcs8_der_for_loopback_tls(&self) -> zeroize::Zeroizing<Vec<u8>> {
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let document = self
            .0
            .to_pkcs8_der()
            .expect("an Ed25519 key always encodes to PKCS#8");
        zeroize::Zeroizing::new(document.as_bytes().to_vec())
    }

    /// A key from PKCS#8 PEM text.
    pub fn from_pkcs8_pem(pem: &str) -> anyhow::Result<Self> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        ed25519_dalek::SigningKey::from_pkcs8_pem(pem)
            .map(Ed25519SigningKey)
            .map_err(|error| anyhow::anyhow!("failed to decode signing key: {error}"))
    }
}

/// The base64 of `key`'s 32-byte seed, in the form an external supervisor's
/// journal stores its signing key (`supervisor_signing_seed_base64`). Its one
/// caller is the supervisor journal's creation in ryeos-state; the stored text
/// is decoded back with [`Ed25519SigningKey::from_seed`]. Zeroed when dropped.
pub fn supervisor_journal_seed_base64(key: &Ed25519SigningKey) -> zeroize::Zeroizing<String> {
    use base64::Engine as _;
    let seed = zeroize::Zeroizing::new(key.0.to_bytes());
    zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(seed.as_slice()))
}

/// Whether two signing keys hold the same secret, compared in constant time.
/// Its one caller is the supervisor journal's recovery check in ryeos-state,
/// which guards that the signing key the database retains is the exact secret
/// the journal was opened with, so the secrets themselves are compared.
pub fn same_signing_key(a: &Ed25519SigningKey, b: &Ed25519SigningKey) -> bool {
    let a = zeroize::Zeroizing::new(a.0.to_bytes());
    let b = zeroize::Zeroizing::new(b.0.to_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (x, y)| diff | (x ^ y))
        == 0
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
            crate::sha256_hex(library.verifying_key().as_bytes())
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
    fn the_loopback_tls_der_is_the_pem_body_and_decodes_to_the_same_key() {
        use base64::Engine as _;
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        let key = Ed25519SigningKey::from_seed(&[31u8; 32]);
        let der = key.to_pkcs8_der_for_loopback_tls();
        let pem = key.to_pkcs8_pem().unwrap();
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        assert_eq!(
            der.as_slice(),
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap()
                .as_slice()
        );
        let decoded = ed25519_dalek::SigningKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            decoded.verifying_key().as_bytes(),
            key.public_key().raw_bytes()
        );
    }

    #[test]
    fn the_journal_seed_round_trips_and_keys_compare_by_secret() {
        use base64::Engine as _;
        let key = Ed25519SigningKey::from_seed(&[21u8; 32]);
        let text = supervisor_journal_seed_base64(&key);
        let seed: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(seed, [21u8; 32]);
        let again = Ed25519SigningKey::from_seed(&seed);
        assert!(same_signing_key(&key, &again));
        assert!(!same_signing_key(
            &key,
            &Ed25519SigningKey::from_seed(&[22u8; 32])
        ));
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
