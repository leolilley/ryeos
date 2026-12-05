//! Public keys and signatures this crate reads, through Lillux's one key
//! path. Every site here admits Ed25519 only: a key of another algorithm is
//! refused `key_algorithm_not_admitted_for_role`, never read as a malformed
//! Ed25519 key. Each site keeps its own refusal text and gains the typed
//! reason after it.

use lillux::crypto::key::{KeyParseError, MalformedKey};
use lillux::crypto::{KeyAlgorithm, KeySignature, PublicKey, admitted_algorithms, role};

/// The refusal texts a site uses for each way a carried key can be wrong.
pub(crate) struct KeyRefusals<'a> {
    /// The key is not tagged with an algorithm this site reads.
    pub not_ed25519: &'a str,
    /// The key's bytes have the wrong length.
    pub wrong_length: &'a str,
    /// The key is otherwise malformed.
    pub malformed: &'a str,
}

fn parse_refusal(error: &KeyParseError, refusals: &KeyRefusals<'_>) -> anyhow::Error {
    let text = match error {
        KeyParseError::MissingTag | KeyParseError::UnknownAlgorithm { .. } => refusals.not_ed25519,
        KeyParseError::Malformed {
            reason: MalformedKey::Length { .. },
            ..
        } => refusals.wrong_length,
        _ => refusals.malformed,
    };
    anyhow::anyhow!("{text}: {}: {error}", error.code())
}

/// A tagged `<algorithm>:<base64>` key, admitted by the item-signer row of
/// the key-role table and named `role` in refusals.
pub(crate) fn tagged_key(
    text: &str,
    role: &str,
    refusals: &KeyRefusals<'_>,
) -> anyhow::Result<PublicKey> {
    let key = PublicKey::parse(text).map_err(|error| parse_refusal(&error, refusals))?;
    key.require(admitted_algorithms(role::ITEM_SIGNER), role)
        .map_err(|error| anyhow::anyhow!("{}: {}: {error}", refusals.not_ed25519, error.code()))?;
    Ok(key)
}

/// An untagged Ed25519 key held as raw bytes.
pub(crate) fn raw_key(bytes: &[u8], refusal: &str) -> anyhow::Result<PublicKey> {
    PublicKey::from_raw(KeyAlgorithm::Ed25519, bytes)
        .map_err(|error| anyhow::anyhow!("{refusal}: {}: {error}", error.code()))
}

/// A node's own key, refused unless the node role admits its algorithm.
pub(crate) fn from_trusted(key: &PublicKey) -> anyhow::Result<PublicKey> {
    lillux::crypto::require_role(key, role::NODE)
        .map(PublicKey::clone)
        .map_err(|error| anyhow::anyhow!("trusted key refused: {}: {error}", error.code()))
}

/// The 32 raw bytes of an Ed25519 key, for the fixed-width key fields of
/// retained documents.
pub(crate) fn ed25519_array(key: &PublicKey) -> anyhow::Result<[u8; 32]> {
    anyhow::ensure!(
        key.algorithm() == KeyAlgorithm::Ed25519,
        "the key is not an Ed25519 key"
    );
    key.raw_bytes()
        .try_into()
        .map_err(|_| anyhow::anyhow!("the Ed25519 key is not 32 bytes"))
}

/// Signature bytes read for verification.
pub(crate) fn signature(bytes: &[u8], refusal: &str) -> anyhow::Result<KeySignature> {
    KeySignature::from_bytes(bytes)
        .map_err(|error| anyhow::anyhow!("{refusal}: {}: {error}", error.code()))
}

/// Verify `signature` over `message` under `key`.
pub(crate) fn verify(
    key: &PublicKey,
    message: &[u8],
    signature: &KeySignature,
    refusal: &str,
) -> anyhow::Result<()> {
    key.verify(message, signature)
        .map_err(|error| anyhow::anyhow!("{refusal}: {}: {error}", error.code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// The P-256 base point, uncompressed: a valid P-256 public key.
    const P256_GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    const REFUSALS: KeyRefusals<'static> = KeyRefusals {
        not_ed25519: "key is not Ed25519",
        wrong_length: "key has wrong length",
        malformed: "key is malformed",
    };

    fn p256_key_text() -> String {
        let bytes: Vec<u8> = (0..P256_GENERATOR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&P256_GENERATOR[i..i + 2], 16).unwrap())
            .collect();
        format!(
            "p256:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    }

    #[test]
    fn a_p256_key_is_refused_as_not_admitted_for_the_role() {
        let text = p256_key_text();
        assert!(
            PublicKey::parse(&text).is_ok(),
            "the generator is a valid point"
        );
        let refused = tagged_key(&text, "retained verifier", &REFUSALS)
            .unwrap_err()
            .to_string();
        assert!(
            refused.starts_with("key is not Ed25519: key_algorithm_not_admitted_for_role"),
            "{refused}"
        );
        assert!(refused.contains("retained verifier"), "{refused}");
    }

    #[test]
    fn an_ed25519_key_reads_and_keeps_its_fingerprint() {
        let signing = lillux::crypto::Ed25519SigningKey::from_seed(&[9u8; 32]);
        let verifying = signing.public_key();
        let text = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(verifying.raw_bytes())
        );
        let key = tagged_key(&text, "signer", &REFUSALS).unwrap();
        assert_eq!(key.fingerprint().to_hex(), verifying.fingerprint().to_hex());
        assert_eq!(key, verifying);
    }

    #[test]
    fn each_malformed_key_gets_its_site_text() {
        let short = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode([7u8; 31])
        );
        assert!(
            tagged_key(&short, "signer", &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("key has wrong length: key_malformed")
        );
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(
            raw_key(&identity, "key is weak")
                .unwrap_err()
                .to_string()
                .starts_with("key is weak: key_malformed")
        );
        assert!(
            tagged_key("rsa:AAAA", "signer", &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("key is not Ed25519: key_algorithm_unknown")
        );
    }
}
