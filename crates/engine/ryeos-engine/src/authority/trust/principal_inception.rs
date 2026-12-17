//! The signed inception body of a principal record: the root key's own
//! statement, made once, of the principal it roots and where its private half
//! is held.
//!
//! The principal id stays the root key's solo id (the digest of a separate,
//! unsigned solo body under its own schema); this body does not re-key it.
//! The body's digest is the anchor of the record's line of history (the first
//! event names it as `previous`, and a record with no events has it as its
//! head), so two bodies for one root are two histories and the custody a body
//! states cannot be swapped under a pinned head.

use base64::Engine as _;
use lillux::Sha256Digest;
use lillux::crypto::{Ed25519SigningKey, Signer as _};
use ryeos_state::principal_id::PrincipalId;
use serde::{Deserialize, Serialize};

use super::{KeyCustody, PrincipalRecordRefusal};

/// Schema tag of the signed inception body.
pub const PRINCIPAL_RECORD_INCEPTION_SCHEMA: &str = "ryeos/principal-record-inception/v1";
/// Domain separator of the inception digest.
const INCEPTION_SIGNING_DOMAIN: &str = "ryeos-principal-record-inception-v1";

/// The root key's inception statement. Fields serialize in this order with no
/// whitespace, `custody` omitted when absent, and that serialization is what
/// the digest covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalInceptionBody {
    pub schema: String,
    /// `pid:v1:<hex>`, the solo principal of `subject_public`.
    pub principal: String,
    /// Tagged `<algorithm>:<base64>` public key of the root; the record's
    /// `root_public`.
    pub subject_public: String,
    /// Where the private half of the root key is held; required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<KeyCustody>,
}

impl PrincipalInceptionBody {
    fn signing_string(&self) -> Result<String, PrincipalRecordRefusal> {
        let body = serde_json::to_string(self).map_err(|error| {
            PrincipalRecordRefusal::InceptionMalformed(format!("serialize body: {error}"))
        })?;
        Ok(format!("{INCEPTION_SIGNING_DOMAIN}\n{body}"))
    }

    /// The inception digest, `sha256:<64 lowercase hex>`.
    pub fn digest(&self) -> Result<String, PrincipalRecordRefusal> {
        Ok(Sha256Digest::of(self.signing_string()?.as_bytes()).to_string())
    }

    /// The bare hex of the digest, the text the root signature covers.
    pub(super) fn signing_text(&self) -> Result<String, PrincipalRecordRefusal> {
        Ok(Sha256Digest::of(self.signing_string()?.as_bytes()).to_bare_hex())
    }

    /// Check the schema, the custody, and that the body names `principal`
    /// and `root_public`.
    pub(super) fn shape_check(
        &self,
        principal: &str,
        root_public: &str,
    ) -> Result<(), PrincipalRecordRefusal> {
        use PrincipalRecordRefusal as R;
        if self.schema != PRINCIPAL_RECORD_INCEPTION_SCHEMA {
            return Err(R::InceptionMalformed(format!(
                "unknown schema {}",
                self.schema
            )));
        }
        if self.principal != principal {
            return Err(R::InceptionMalformed(
                "the inception names another principal".into(),
            ));
        }
        if self.subject_public != root_public {
            return Err(R::InceptionMalformed(
                "the inception names another root key".into(),
            ));
        }
        match self.custody {
            None => Err(R::CustodyMissing { seq: 0 }),
            Some(KeyCustody::Unknown) => Err(R::CustodyUnknown { seq: 0 }),
            Some(_) => Ok(()),
        }
    }
}

/// The inception body with the root key's signature over its digest text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrincipalInception {
    pub body: PrincipalInceptionBody,
    /// Base64 signature by the root key over the digest text.
    pub signature: String,
}

impl SignedPrincipalInception {
    /// The body for `root` stating `custody`, signed by `root`.
    pub fn sign(
        root: &Ed25519SigningKey,
        custody: KeyCustody,
    ) -> Result<Self, PrincipalRecordRefusal> {
        let public = format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(root.verifying_key().to_bytes())
        );
        let fingerprint = format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&root.verifying_key())
        );
        let principal = PrincipalId::solo(&fingerprint)
            .map_err(|error| {
                PrincipalRecordRefusal::RootMismatch(format!(
                    "root key has no solo principal: {error:#}"
                ))
            })?
            .to_string();
        Self::sign_body(
            PrincipalInceptionBody {
                schema: PRINCIPAL_RECORD_INCEPTION_SCHEMA.to_owned(),
                principal,
                subject_public: public,
                custody: Some(custody),
            },
            root,
        )
    }

    /// Sign `body` as it stands with `root`.
    pub fn sign_body(
        body: PrincipalInceptionBody,
        root: &Ed25519SigningKey,
    ) -> Result<Self, PrincipalRecordRefusal> {
        let bytes = body.signing_text()?.into_bytes();
        Ok(Self {
            signature: base64::engine::general_purpose::STANDARD
                .encode(root.sign(&bytes).to_bytes()),
            body,
        })
    }

    /// The inception digest.
    pub fn digest(&self) -> Result<String, PrincipalRecordRefusal> {
        self.body.digest()
    }
}

#[cfg(test)]
#[path = "principal_inception_tests.rs"]
mod tests;
