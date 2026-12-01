//! The signed record of a visitor's consent to a program: its body, and the
//! exact bytes its signer signs.
//!
//! The record is signed by the visitor's own key where that key lives (the
//! command line) and verified by the node, so both build the signed bytes
//! here. The bytes start with a signing domain no other record uses, so a
//! consent signature verifies as nothing else and nothing else verifies as a
//! consent. The node owns verification; this module holds no key.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema name inside the signed record body.
pub const PROGRAM_CONSENT_RECORD_SCHEMA: &str = "ryeos.program_consent_record.v1";
/// Domain separator of the signed bytes.
pub const PROGRAM_CONSENT_SIGNING_DOMAIN: &str = "ryeos-program-consent-v1";

/// The signed statement. Field order is the canonical order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramConsentBody {
    pub schema: String,
    pub bundle: String,
    /// The bundle's publisher fingerprint the visitor consented under.
    pub publisher_fingerprint: String,
    pub manifest_digest: String,
    /// The digest of the consent document the visitor was shown.
    pub consent_digest: String,
    /// `fp:<hex>` of the key that signs the record.
    pub signer: String,
    /// `fp:<hex>` of the node the record is good on.
    pub node: String,
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl ProgramConsentBody {
    /// The domain-separated text whose digest is signed.
    pub fn signing_string(&self) -> Result<String, serde_json::Error> {
        let body = serde_json::to_string(self)?;
        Ok(format!("{PROGRAM_CONSENT_SIGNING_DOMAIN}\n{body}"))
    }

    /// The bytes the signer signs: the lowercase hex sha256 of the
    /// domain-separated body.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let digest = Sha256::digest(self.signing_string()?.as_bytes());
        Ok(digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes())
    }

    /// The signer's fingerprint without the `fp:` prefix, when it is one.
    pub fn signer_fingerprint(&self) -> Option<&str> {
        self.signer
            .strip_prefix("fp:")
            .filter(|fingerprint| is_hex_digest(fingerprint))
    }

    /// The node's fingerprint without the `fp:` prefix, when it is one.
    pub fn node_fingerprint(&self) -> Option<&str> {
        self.node
            .strip_prefix("fp:")
            .filter(|fingerprint| is_hex_digest(fingerprint))
    }

    /// Shape checks that need no key: the schema, a plain bundle name, three
    /// digests and two canonical `fp:` keys. Returns why not.
    pub fn shape_error(&self) -> Option<&'static str> {
        if self.schema != PROGRAM_CONSENT_RECORD_SCHEMA {
            return Some("unknown schema");
        }
        if crate::bundle_name::validate_bundle_name(&self.bundle).is_err() {
            return Some("bundle is not a plain bundle name");
        }
        if !is_hex_digest(&self.publisher_fingerprint) {
            return Some("publisher_fingerprint is not a lowercase sha256 digest");
        }
        if !is_hex_digest(&self.manifest_digest) {
            return Some("manifest_digest is not a lowercase sha256 digest");
        }
        if !is_hex_digest(&self.consent_digest) {
            return Some("consent_digest is not a lowercase sha256 digest");
        }
        if self.signer_fingerprint().is_none() {
            return Some("signer is not a canonical `fp:` key");
        }
        if self.node_fingerprint().is_none() {
            return Some("node is not a canonical `fp:` key");
        }
        None
    }
}

/// A record with its signer's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedProgramConsent {
    pub body: ProgramConsentBody,
    /// Base64 Ed25519 signature over [`ProgramConsentBody::signing_bytes`].
    pub signature: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> ProgramConsentBody {
        ProgramConsentBody {
            schema: PROGRAM_CONSENT_RECORD_SCHEMA.to_owned(),
            bundle: "demo".to_owned(),
            publisher_fingerprint: "a".repeat(64),
            manifest_digest: "b".repeat(64),
            consent_digest: "c".repeat(64),
            signer: format!("fp:{}", "d".repeat(64)),
            node: format!("fp:{}", "e".repeat(64)),
        }
    }

    #[test]
    fn the_signed_bytes_are_the_hex_digest_of_the_domain_separated_body() {
        let body = body();
        let signed = String::from_utf8(body.signing_bytes().unwrap()).unwrap();
        assert_eq!(signed.len(), 64);
        assert!(
            body.signing_string()
                .unwrap()
                .starts_with("ryeos-program-consent-v1\n{")
        );
        assert_eq!(body.shape_error(), None);
    }

    #[test]
    fn a_body_with_a_shell_bundle_name_or_a_bad_key_is_malformed() {
        let mut bad = body();
        bad.bundle = "demo;id".to_owned();
        assert!(bad.shape_error().is_some());
        let mut bad = body();
        bad.signer = "d".repeat(64);
        assert!(bad.shape_error().is_some());
    }
}
