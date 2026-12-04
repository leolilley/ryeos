//! Signer keys and signatures that state records carry, read through Lillux's
//! one key path. Every site here admits Ed25519 only: a key of another
//! algorithm is refused `key_algorithm_not_admitted_for_role`, never read as a
//! malformed Ed25519 key. Each site keeps its own refusal text and gains the
//! typed reason after it.

use base64::Engine as _;
use lillux::crypto::key::KeyParseError;
use lillux::crypto::{KeyAlgorithm, KeySignature, PublicKey};

/// The algorithms a state record's signer key may have.
pub(crate) const SIGNER_ALGORITHMS: &[KeyAlgorithm] = &[KeyAlgorithm::Ed25519];

/// The refusal texts a site uses for each way a carried key can be wrong.
pub(crate) struct KeyRefusals<'a> {
    /// The key is not tagged with an algorithm this site reads.
    pub not_ed25519: &'a str,
    /// The key's bytes have the wrong length.
    pub wrong_length: &'a str,
    /// The key is otherwise malformed, or not in its canonical encoding.
    pub differs: &'a str,
    /// The key is a small-order point.
    pub small_order: &'a str,
}

fn parse_refusal(error: &KeyParseError, refusals: &KeyRefusals<'_>) -> anyhow::Error {
    use lillux::crypto::key::MalformedKey;
    let text = match error {
        KeyParseError::MissingTag | KeyParseError::UnknownAlgorithm { .. } => refusals.not_ed25519,
        KeyParseError::Malformed {
            reason: MalformedKey::Length { .. },
            ..
        } => refusals.wrong_length,
        KeyParseError::Malformed {
            reason: MalformedKey::SmallOrder,
            ..
        } => refusals.small_order,
        _ => refusals.differs,
    };
    anyhow::anyhow!("{text}: {}: {error}", error.code())
}

/// A tagged `ed25519:<base64>` signer key, admitted for `role`, whose text is
/// the key's canonical tagged form.
pub(crate) fn tagged_signer_key(
    text: &str,
    role: &str,
    refusals: &KeyRefusals<'_>,
) -> anyhow::Result<PublicKey> {
    let key = PublicKey::parse(text).map_err(|error| parse_refusal(&error, refusals))?;
    key.require(SIGNER_ALGORITHMS, role)
        .map_err(|error| anyhow::anyhow!("{}: {}: {error}", refusals.not_ed25519, error.code()))?;
    anyhow::ensure!(key.to_tagged_string() == text, "{}", refusals.differs);
    Ok(key)
}

/// An untagged base64 Ed25519 key (the external channel's form), whose text
/// is the canonical encoding of its bytes.
pub(crate) fn untagged_ed25519_key(
    text: &str,
    refusals: &KeyRefusals<'_>,
) -> anyhow::Result<PublicKey> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|error| anyhow::anyhow!("{}: {error}", refusals.differs))?;
    anyhow::ensure!(
        base64::engine::general_purpose::STANDARD.encode(&bytes) == text,
        "{}",
        refusals.differs
    );
    PublicKey::from_raw(KeyAlgorithm::Ed25519, &bytes)
        .map_err(|error| parse_refusal(&error, refusals))
}

/// A trust store's Ed25519 key as the one path's key.
pub(crate) fn from_trusted(key: &lillux::crypto::VerifyingKey) -> anyhow::Result<PublicKey> {
    PublicKey::from_ed25519(*key)
        .map_err(|error| anyhow::anyhow!("trusted key refused: {}: {error}", error.code()))
}

/// Verify a standard-base64 signature over `message`. `refusal` is the site's
/// own text; the typed reason follows it.
pub(crate) fn verify_base64(
    key: &PublicKey,
    message: &[u8],
    signature_b64: &str,
    refusal: &str,
) -> anyhow::Result<()> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|error| anyhow::anyhow!("{refusal}: signature is not base64: {error}"))?;
    verify_bytes(key, message, &bytes, refusal)
}

/// Verify raw signature bytes over `message`.
pub(crate) fn verify_bytes(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
    refusal: &str,
) -> anyhow::Result<()> {
    let signature = KeySignature::from_bytes(signature)
        .map_err(|error| anyhow::anyhow!("{refusal}: {}: {error}", error.code()))?;
    key.verify(message, &signature)
        .map_err(|error| anyhow::anyhow!("{refusal}: {}: {error}", error.code()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The P-256 base point, uncompressed: a valid P-256 public key.
    const P256_GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    const REFUSALS: KeyRefusals<'static> = KeyRefusals {
        not_ed25519: "signer key is not Ed25519",
        wrong_length: "signer key has wrong length",
        differs: "signer key differs",
        small_order: "signer key is weak",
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
    fn a_p256_signer_key_is_refused_as_not_admitted_for_the_role() {
        let text = p256_key_text();
        assert!(
            PublicKey::parse(&text).is_ok(),
            "the generator is a valid point"
        );
        let refused = tagged_signer_key(&text, "historical Bundle verifier", &REFUSALS)
            .unwrap_err()
            .to_string();
        assert!(
            refused.starts_with("signer key is not Ed25519: key_algorithm_not_admitted_for_role"),
            "{refused}"
        );
        assert!(refused.contains("historical Bundle verifier"), "{refused}");
    }

    #[test]
    fn an_ed25519_signer_key_reads_and_keeps_its_fingerprint() {
        let signing = lillux::crypto::signing_key_from_seed(&[9u8; 32]);
        let verifying = signing.verifying_key();
        let text = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(verifying.as_bytes())
        );
        let key = tagged_signer_key(&text, "signer", &REFUSALS).unwrap();
        assert_eq!(
            key.fingerprint().to_hex(),
            lillux::crypto::fingerprint(&verifying)
        );
    }

    #[test]
    fn each_malformed_signer_key_gets_its_site_text() {
        let short = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode([7u8; 31])
        );
        assert!(
            tagged_signer_key(&short, "signer", &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("signer key has wrong length: key_malformed")
        );
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(identity)
        );
        assert!(
            tagged_signer_key(&weak, "signer", &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("signer key is weak: key_malformed")
        );
        assert!(
            tagged_signer_key("rsa:AAAA", "signer", &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("signer key is not Ed25519: key_algorithm_unknown")
        );
        let p256_untagged = p256_key_text();
        let untagged = p256_untagged.strip_prefix("p256:").unwrap();
        assert!(
            untagged_ed25519_key(untagged, &REFUSALS)
                .unwrap_err()
                .to_string()
                .starts_with("signer key has wrong length: key_malformed")
        );
    }
}
