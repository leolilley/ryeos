//! The payload an item's signature line covers.
//!
//! A signature line binds, under one signature: the domain the verifier
//! expects, the time the signer claims, the content hash, the signer's
//! fingerprint and the algorithm tag. The payload text is, in this order and
//! each field followed by one `\n`:
//!
//! ```text
//! <domain>
//! <signed_at>
//! <content_hash>
//! <fingerprint>
//! <algorithm tag>
//! ```
//!
//! The signer signs the SHA-256 hex digest of that text. The verifier builds
//! the same text from the domain it is asking for, never from the line, so a
//! line made for one kind of document verifies as no other, and none of its
//! other fields can be swapped. The time is the signer's claim; nothing here
//! witnesses it.
//!
//! The signature field is `<tag>.<base64>`; the verifier dispatches on the
//! tag. An unknown tag is refused with its name.
//!
//! Lines directly after a signature line that start with `STAMP_PREFIX` are a
//! stamp area, reserved for a later witness. They are not part of the content
//! and are excluded from the content hash by rule; any other line is content.

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Length of an ed25519 signature field: the tag, a dot and 88 base64 bytes.
pub const SIGNATURE_FIELD_LEN: usize = ED25519_TAG.len() + 1 + 88;

/// Marker a stamp line starts with, after the item's comment prefix.
pub const STAMP_PREFIX: &str = "ryeos:stamp:";

/// The one algorithm tag signed today.
pub const ED25519_TAG: &str = "ed25519";

const ITEM_LINE_DOMAIN: &str = "ryeos-item-line-v1";
const DOCUMENT_LINE_DOMAIN: &str = "ryeos-document-line-v1";
const EVIDENCE_LINE_DOMAIN: &str = "ryeos-evidence-line-v1";

/// Which mechanism's verifier is asking. The signer chooses its domain with
/// the same function the verifiers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineDomain {
    /// An item the engine resolves, trusts and loads.
    Item,
    /// A bundle manifest or an authored node document read by the daemon.
    Document,
    /// Evidence a node keeps and re-reads: operation records and journals.
    Evidence,
}

impl LineDomain {
    /// Every domain, in a fixed order.
    pub const ALL: [LineDomain; 3] = [LineDomain::Item, LineDomain::Document, LineDomain::Evidence];

    /// The registered signing-domain text.
    pub const fn text(self) -> &'static str {
        match self {
            LineDomain::Item => ITEM_LINE_DOMAIN,
            LineDomain::Document => DOCUMENT_LINE_DOMAIN,
            LineDomain::Evidence => EVIDENCE_LINE_DOMAIN,
        }
    }
}

/// Why a line did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeRefusal {
    /// The signature field names an algorithm this release does not verify.
    UnknownAlgorithm { tag: String },
    /// The signature field is not `<tag>.<base64>`, or its bytes are the
    /// wrong length for the tag.
    Malformed,
    /// The signature does not verify for this payload and key.
    Invalid,
}

impl EnvelopeRefusal {
    /// The stable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            EnvelopeRefusal::UnknownAlgorithm { .. } => "signature_algorithm_unknown",
            EnvelopeRefusal::Malformed => "signature_malformed",
            EnvelopeRefusal::Invalid => "signature_invalid",
        }
    }
}

/// The text a line's signature covers.
pub fn payload(
    domain: LineDomain,
    signed_at: &str,
    content_hash: &str,
    fingerprint: &str,
    tag: &str,
) -> String {
    format!(
        "{}\n{signed_at}\n{content_hash}\n{fingerprint}\n{tag}\n",
        domain.text()
    )
}

fn digest(text: &str) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(text.as_bytes()).iter() {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Sign a line's payload; returns the signature field `<tag>.<base64>`.
pub fn sign_field(
    key: &SigningKey,
    domain: LineDomain,
    signed_at: &str,
    content_hash: &str,
    fingerprint: &str,
) -> String {
    let signed = digest(&payload(
        domain,
        signed_at,
        content_hash,
        fingerprint,
        ED25519_TAG,
    ));
    let signature: ed25519_dalek::Signature = key.sign(signed.as_bytes());
    format!(
        "{ED25519_TAG}.{}",
        base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
    )
}

/// The message a line's signature covers: the digest of the payload for
/// `domain`. Verifiers that hold a key of their own type verify this message
/// with it; [`verify_field`] does so for an Ed25519 key.
pub fn signed_message(
    domain: LineDomain,
    signed_at: &str,
    content_hash: &str,
    fingerprint: &str,
) -> String {
    digest(&payload(
        domain,
        signed_at,
        content_hash,
        fingerprint,
        ED25519_TAG,
    ))
}

/// The base64 signature bytes of an Ed25519 signature field, refusing an
/// unknown algorithm tag and a field with no tag.
pub fn ed25519_field_base64(field: &str) -> Result<&str, EnvelopeRefusal> {
    let (tag, encoded) = field.split_once('.').ok_or(EnvelopeRefusal::Malformed)?;
    if tag == ED25519_TAG {
        Ok(encoded)
    } else {
        Err(EnvelopeRefusal::UnknownAlgorithm {
            tag: tag.to_owned(),
        })
    }
}

/// Verify a signature field against the payload the verifier builds for
/// `domain`. Dispatches on the tag, not on the field's length.
pub fn verify_field(
    key: &VerifyingKey,
    domain: LineDomain,
    signed_at: &str,
    content_hash: &str,
    fingerprint: &str,
    field: &str,
) -> Result<(), EnvelopeRefusal> {
    let (tag, encoded) = field.split_once('.').ok_or(EnvelopeRefusal::Malformed)?;
    match tag {
        ED25519_TAG => {
            let signed = digest(&payload(domain, signed_at, content_hash, fingerprint, tag));
            super::check_signature(&signed, encoded, key).map_err(|error| match error {
                crate::crypto::key::VerifyError::Malformed { .. } => EnvelopeRefusal::Malformed,
                _ => EnvelopeRefusal::Invalid,
            })
        }
        other => Err(EnvelopeRefusal::UnknownAlgorithm {
            tag: other.to_owned(),
        }),
    }
}

/// Whether `line` is a stamp line under the item's comment `prefix`.
pub fn is_stamp_line(line: &str, prefix: &str) -> bool {
    line.trim()
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.trim_start().starts_with(STAMP_PREFIX))
}

/// Byte length of the stamp lines at the start of `text` (the lines directly
/// after a signature line). They are outside the signed content hash, so a
/// stamp can be added without re-signing; any other line changes the hash.
pub fn leading_stamp_len(text: &str, prefix: &str) -> usize {
    let mut len = 0;
    for segment in text.split_inclusive('\n') {
        let line = segment.trim_end_matches('\n').trim_end_matches('\r');
        if !is_stamp_line(line, prefix) {
            break;
        }
        len += segment.len();
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    const AT: &str = "2026-12-18T00:00:00Z";
    const HASH: &str = "ab";
    const FP: &str = "cd";

    #[test]
    fn a_line_verifies_only_under_its_own_domain() {
        let field = sign_field(&key(), LineDomain::Item, AT, HASH, FP);
        let public = key().verifying_key();
        assert!(verify_field(&public, LineDomain::Item, AT, HASH, FP, &field).is_ok());
        for other in LineDomain::ALL {
            if other == LineDomain::Item {
                continue;
            }
            assert_eq!(
                verify_field(&public, other, AT, HASH, FP, &field),
                Err(EnvelopeRefusal::Invalid),
                "{other:?}"
            );
        }
    }

    #[test]
    fn changing_any_covered_field_fails() {
        let field = sign_field(&key(), LineDomain::Item, AT, HASH, FP);
        let public = key().verifying_key();
        let bad = |at: &str, hash: &str, fp: &str| {
            verify_field(&public, LineDomain::Item, at, hash, fp, &field).is_err()
        };
        assert!(bad("2026-12-18T00:00:01Z", HASH, FP));
        assert!(bad(AT, "ac", FP));
        assert!(bad(AT, HASH, "ce"));
        // The tag is inside the payload: a field carrying another tag over the
        // same bytes is refused as an unknown tag, never verified.
        let swapped = field.replacen("ed25519", "ed25519x", 1);
        assert_eq!(
            verify_field(&public, LineDomain::Item, AT, HASH, FP, &swapped),
            Err(EnvelopeRefusal::UnknownAlgorithm {
                tag: "ed25519x".into()
            })
        );
    }

    #[test]
    fn an_unknown_tag_is_refused_with_its_name() {
        let refused = verify_field(
            &key().verifying_key(),
            LineDomain::Item,
            AT,
            HASH,
            FP,
            "dilithium.AAAA",
        )
        .unwrap_err();
        assert_eq!(refused.code(), "signature_algorithm_unknown");
        assert_eq!(
            refused,
            EnvelopeRefusal::UnknownAlgorithm {
                tag: "dilithium".into()
            }
        );
    }

    #[test]
    fn an_old_bare_signature_fails_like_any_bad_line() {
        let old = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        assert_eq!(
            verify_field(&key().verifying_key(), LineDomain::Item, AT, HASH, FP, &old),
            Err(EnvelopeRefusal::Malformed)
        );
    }

    #[test]
    fn a_signature_of_another_length_is_dispatched_by_tag_and_refused_by_length() {
        let short = format!(
            "{ED25519_TAG}.{}",
            base64::engine::general_purpose::STANDARD.encode([1u8; 32])
        );
        assert_eq!(
            verify_field(
                &key().verifying_key(),
                LineDomain::Item,
                AT,
                HASH,
                FP,
                &short
            ),
            Err(EnvelopeRefusal::Malformed)
        );
    }

    #[test]
    fn the_payload_layout_is_fixed() {
        assert_eq!(
            payload(LineDomain::Item, "T", "H", "F", "ed25519"),
            "ryeos-item-line-v1\nT\nH\nF\ned25519\n"
        );
    }

    #[test]
    fn a_stamp_line_is_recognised_and_an_ordinary_line_is_not() {
        assert!(is_stamp_line("# ryeos:stamp:witness:abc", "#"));
        assert!(!is_stamp_line("# an added line", "#"));
    }
}
