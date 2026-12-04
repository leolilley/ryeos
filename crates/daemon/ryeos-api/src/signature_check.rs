//! Request, claim and attestation signatures read through Lillux's one key
//! path. Each site keeps its own refusal text; a signature that verifies only
//! under the non-strict Ed25519 rules is told apart by its code.

use lillux::crypto::key::{KeyParseError, MalformedKey, VerifyError};
use lillux::crypto::{KeyAlgorithm, KeySignature, PublicKey, VerifyingKey};

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureCheck {
    /// Not standard base64.
    Encoding,
    /// Malformed, or does not verify.
    Invalid,
    /// Verifies only under the non-strict rules.
    NotStrict,
}

impl SignatureCheck {
    /// The site's text for this refusal: `encoding` for bad base64, `invalid`
    /// otherwise, with the code appended for a non-strict-only signature.
    pub(crate) fn text(self, encoding: &str, invalid: &str) -> String {
        match self {
            SignatureCheck::Encoding => encoding.to_string(),
            SignatureCheck::Invalid => invalid.to_string(),
            SignatureCheck::NotStrict => format!("{invalid}: ed25519_signature_not_strict"),
        }
    }
}

/// Verify a standard-base64 signature over `message` with `key`.
pub(crate) fn verify_base64(
    key: &PublicKey,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), SignatureCheck> {
    let signature = KeySignature::from_base64(signature_b64).map_err(|error| {
        if error == lillux::crypto::key::SignatureParseError::Base64 {
            SignatureCheck::Encoding
        } else {
            SignatureCheck::Invalid
        }
    })?;
    key.verify(message, &signature)
        .map_err(|error| match error {
            VerifyError::Ed25519NotStrict => SignatureCheck::NotStrict,
            _ => SignatureCheck::Invalid,
        })
}

/// Verify with a key a grant or pin still holds as the Ed25519 library key.
pub(crate) fn verify_ed25519_base64(
    key: &VerifyingKey,
    message: &[u8],
    signature_b64: &str,
) -> Result<(), SignatureCheck> {
    let key = PublicKey::from_ed25519(*key).map_err(|_| SignatureCheck::Invalid)?;
    verify_base64(&key, message, signature_b64)
}

/// How a tagged key was refused, for the site to word.
#[derive(Debug)]
pub(crate) enum KeyRefusal {
    /// No tag, an unknown tag, or an algorithm the role does not admit.
    NotAdmitted(String),
    /// Not standard base64.
    Base64,
    /// The wrong length for its algorithm.
    Length,
    /// Not a valid key (not a point, small order).
    Invalid(String),
}

/// A tagged key admitted for `role`, Ed25519 only.
pub(crate) fn tagged_ed25519(text: &str, role: &str) -> Result<PublicKey, KeyRefusal> {
    let key = PublicKey::parse(text).map_err(|error| match &error {
        KeyParseError::MissingTag | KeyParseError::UnknownAlgorithm { .. } => {
            KeyRefusal::NotAdmitted(format!("{}: {error}", error.code()))
        }
        KeyParseError::Malformed {
            reason: MalformedKey::Base64,
            ..
        } => KeyRefusal::Base64,
        KeyParseError::Malformed {
            reason: MalformedKey::Length { .. },
            ..
        } => KeyRefusal::Length,
        _ => KeyRefusal::Invalid(format!("{}: {error}", error.code())),
    })?;
    key.require(&[KeyAlgorithm::Ed25519], role)
        .map_err(|error| KeyRefusal::NotAdmitted(format!("{}: {error}", error.code())))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use lillux::crypto::Signer as _;

    /// The P-256 base point, uncompressed: a valid P-256 public key.
    const P256_GENERATOR: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    #[test]
    fn a_p256_key_is_refused_as_not_admitted() {
        let bytes: Vec<u8> = (0..P256_GENERATOR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&P256_GENERATOR[i..i + 2], 16).unwrap())
            .collect();
        let text = format!(
            "p256:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        );
        match tagged_ed25519(&text, "authorized key") {
            Err(KeyRefusal::NotAdmitted(detail)) => assert!(
                detail.starts_with("key_algorithm_not_admitted_for_role"),
                "{detail}"
            ),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn request_signatures_verify_and_refusals_keep_their_site_texts() {
        let signing = lillux::crypto::signing_key_from_seed(&[4u8; 32]);
        let verifying = signing.verifying_key();
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(signing.sign(b"request").to_bytes());
        assert_eq!(
            verify_ed25519_base64(&verifying, b"request", &encoded),
            Ok(())
        );
        let wrong = verify_ed25519_base64(&verifying, b"other", &encoded).unwrap_err();
        assert_eq!(
            wrong.text("bad encoding", "invalid signature"),
            "invalid signature"
        );
        let garbled = verify_ed25519_base64(&verifying, b"request", "not base64!").unwrap_err();
        assert_eq!(
            garbled.text("bad encoding", "invalid signature"),
            "bad encoding"
        );
        assert_eq!(
            SignatureCheck::NotStrict.text("bad encoding", "invalid signature"),
            "invalid signature: ed25519_signature_not_strict"
        );
    }
}
