//! Keys and signatures the trust records carry, read through Lillux's one key
//! path. Every reader here admits Ed25519 only: a key of another algorithm is
//! refused `key_algorithm_not_admitted_for_role`. Each site words its own
//! refusal from [`KeyRead`]; the typed reason travels inside it.

use base64::Engine as _;
use lillux::crypto::key::{KeyParseError, MalformedKey};
use lillux::crypto::{KeyAlgorithm, KeySignature, PublicKey, VerifyingKey};

/// The algorithms a trust record's key may have.
pub(crate) const TRUST_ALGORITHMS: &[KeyAlgorithm] = &[KeyAlgorithm::Ed25519];

/// Why a carried key was refused. Each string is `<code>: <detail>`.
#[derive(Debug)]
pub(crate) enum KeyRead {
    /// No tag, an unknown tag, or an algorithm the role does not admit.
    NotAdmitted(String),
    /// The encoded key is not standard base64.
    Base64(String),
    /// The decoded key has this many bytes, not the algorithm's length.
    Length(usize),
    /// Not a valid key of its algorithm (not a point, small order).
    Invalid(String),
}

fn read_refusal(error: KeyParseError) -> KeyRead {
    let detail = format!("{}: {error}", error.code());
    match error {
        KeyParseError::MissingTag | KeyParseError::UnknownAlgorithm { .. } => {
            KeyRead::NotAdmitted(detail)
        }
        KeyParseError::Malformed {
            reason: MalformedKey::Base64,
            ..
        } => KeyRead::Base64(detail),
        KeyParseError::Malformed {
            reason: MalformedKey::Length { found, .. },
            ..
        } => KeyRead::Length(found),
        _ => KeyRead::Invalid(detail),
    }
}

fn admit(key: PublicKey, role: &str) -> Result<PublicKey, KeyRead> {
    key.require(TRUST_ALGORITHMS, role)
        .map_err(|error| KeyRead::NotAdmitted(format!("{}: {error}", error.code())))?;
    Ok(key)
}

/// A tagged `<algorithm>:<base64>` key admitted for `role`.
pub(crate) fn tagged(text: &str, role: &str) -> Result<PublicKey, KeyRead> {
    admit(PublicKey::parse(text).map_err(read_refusal)?, role)
}

/// An untagged standard-base64 Ed25519 key (the principal and key-link
/// records' form).
pub(crate) fn untagged_ed25519(encoded: &str) -> Result<PublicKey, KeyRead> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| KeyRead::Base64(error.to_string()))?;
    PublicKey::from_raw(KeyAlgorithm::Ed25519, &bytes).map_err(read_refusal)
}

/// A trust store's Ed25519 key as the one path's key.
pub(crate) fn from_trusted(key: &VerifyingKey) -> Result<PublicKey, String> {
    PublicKey::from_ed25519(*key).map_err(|error| format!("{}: {error}", error.code()))
}

/// Verify a standard-base64 signature over `message`. The error is
/// `<code>: <detail>`.
pub(crate) fn verify_base64(
    key: &PublicKey,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|error| format!("signature_malformed: not base64: {error}"))?;
    verify_bytes(key, message, &bytes)
}

/// Verify raw signature bytes over `message`. The error is `<code>: <detail>`.
pub(crate) fn verify_bytes(
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let signature = KeySignature::from_bytes(signature)
        .map_err(|error| format!("{}: {error}", error.code()))?;
    key.verify(message, &signature)
        .map_err(|error| format!("{}: {error}", error.code()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The P-256 base point, uncompressed: a valid P-256 public key.
    const P256_GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn p256_bytes() -> Vec<u8> {
        (0..P256_GENERATOR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&P256_GENERATOR[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_p256_key_is_refused_as_not_admitted_at_every_trust_reader() {
        let text = format!(
            "p256:{}",
            base64::engine::general_purpose::STANDARD.encode(p256_bytes())
        );
        match tagged(&text, "trusted signer") {
            Err(KeyRead::NotAdmitted(detail)) => {
                assert!(
                    detail.starts_with("key_algorithm_not_admitted_for_role"),
                    "{detail}"
                );
                assert!(detail.contains("trusted signer"), "{detail}");
            }
            other => panic!("unexpected {other:?}"),
        }
        // The untagged readers take 32 raw Ed25519 bytes; a P-256 point's 65
        // bytes are refused by length, never read as a key.
        let untagged = base64::engine::general_purpose::STANDARD.encode(p256_bytes());
        assert!(matches!(
            untagged_ed25519(&untagged),
            Err(KeyRead::Length(65))
        ));
    }

    #[test]
    fn an_ed25519_key_reads_and_verifies_through_the_one_path() {
        use lillux::crypto::Signer as _;
        let signing = lillux::crypto::signing_key_from_seed(&[5u8; 32]);
        let text = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().as_bytes())
        );
        let key = tagged(&text, "trusted signer").unwrap();
        let signature = signing.sign(b"message").to_bytes();
        let encoded = base64::engine::general_purpose::STANDARD.encode(signature);
        assert_eq!(verify_base64(&key, b"message", &encoded), Ok(()));
        assert!(
            verify_base64(&key, b"other", &encoded)
                .unwrap_err()
                .starts_with("signature_invalid")
        );
        assert_eq!(key.raw_bytes(), signing.verifying_key().as_bytes());
    }
}
