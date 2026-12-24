//! A first holder adds capabilities to its own grant, on its own signed
//! statement.
//!
//! Adding a capability extends authority, so the admission is the holder's
//! statement itself and not a scope the grant already holds: the grant being
//! extended is the one that lacks it. The statement names the grant it
//! replaces by digest, the capabilities added and the digest of the exact list
//! shown for confirmation, and is signed by the holder's key. The applier
//! verifies the signature against the key the signer registry holds as that
//! holder's current one, and writes the extended grant and its log entry as
//! one act whose `authorized_by` is the statement's digest.

use anyhow::{Context as _, Result, anyhow};
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Act, ActRefusal, Applier, FileWrite};
use crate::authority_log::Envelope;
use crate::grant_body::GrantCapability;
use crate::identity::{
    AuthorizedBy, AuthorizedKeySubject, GrantTerms, VerifiedAuthorizedKeyGrant, WildcardPolicy,
};

/// Kind of the log entry a top-up writes.
pub const TOP_UP_KIND: &str = "grant_extend";

const SIGNING_DOMAIN: &str = "ryeos-first-holder-top-up-v1";

/// What the first holder states: which grant, which capabilities, and the
/// digest of the list the holder confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopUpStatement {
    /// Fingerprint (bare hex) of the holder's key.
    pub holder: String,
    /// Whole-file digest of the grant this statement replaces.
    pub replaces: String,
    /// The capabilities added, in the order they are appended.
    pub added: Vec<GrantCapability>,
    /// [`confirmation_digest`] of `replaces` and `added`.
    pub confirmation: String,
}

/// The digest a person confirms for a list of additions to the grant whose
/// file digest is `replaces`. The one function every shown list, flag and
/// statement uses.
pub fn confirmation_digest(replaces: &str, added: &[GrantCapability]) -> Result<String> {
    let body = json!({ "replaces": replaces, "added": added });
    let text = lillux::canonical_json(&body).map_err(|error| anyhow!("{error}"))?;
    Ok(lillux::cas::sha256_hex(text.as_bytes()))
}

impl TopUpStatement {
    /// The statement for `added`, which the holder confirms by `confirmation`.
    pub fn new(holder: &str, replaces: &str, added: Vec<GrantCapability>) -> Result<Self> {
        let confirmation = confirmation_digest(replaces, &added)?;
        Ok(Self {
            holder: holder.to_owned(),
            replaces: replaces.to_owned(),
            added,
            confirmation,
        })
    }

    fn signing_text(&self) -> Result<String> {
        let body = serde_json::to_value(self).context("encode the statement")?;
        let canonical = lillux::canonical_json(&body).map_err(|error| anyhow!("{error}"))?;
        Ok(format!("{SIGNING_DOMAIN}\n{canonical}"))
    }

    /// This statement signed by `key`.
    pub fn sign(self, key: &Ed25519SigningKey) -> Result<SignedTopUp> {
        let text = self.signing_text()?;
        let signature = key.sign(text.as_bytes());
        Ok(SignedTopUp {
            statement: self,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
        })
    }
}

/// A statement and the holder's signature over it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTopUp {
    pub statement: TopUpStatement,
    pub signature: String,
}

impl SignedTopUp {
    /// The digest the act records as `authorized_by`: of the signed text and
    /// the signature.
    pub fn digest(&self) -> Result<String> {
        let text = self.statement.signing_text()?;
        Ok(lillux::cas::sha256_hex(
            format!("{text}\n{}", self.signature).as_bytes(),
        ))
    }
}

fn refused(code: &'static str, detail: impl Into<String>) -> ActRefusal {
    ActRefusal::Refused {
        code,
        detail: detail.into(),
    }
}

impl Applier<'_> {
    /// Extend the first holder's grant by `signed.statement.added`.
    ///
    /// Refused, and nothing written, unless: the signer registry holds the
    /// holder's key as an active operator signer and its signature over the
    /// statement holds; the grant is one the node issued at genesis, has not
    /// lapsed, ended or been revoked, and is the file the statement names;
    /// `confirmation` is the digest of the list; and every capability added is
    /// new to the grant. Nothing already in the grant changes.
    pub fn extend_first_holder_grant(
        &self,
        node: &crate::identity::NodeIdentity,
        authorized_keys_dir: &std::path::Path,
        signed: &SignedTopUp,
    ) -> Result<Envelope, ActRefusal> {
        let statement = &signed.statement;
        let grant = self.judge_top_up(node, authorized_keys_dir, signed)?;
        let digest = signed.digest()?;
        let mut content = grant.content.clone();
        content.capabilities.extend(statement.added.iter().cloned());
        let terms = GrantTerms {
            expires_at: grant.expires_at,
            authorized_by: AuthorizedBy::principal_request(&statement.holder, Some(digest.clone())),
            issued: grant.issued.clone(),
        };
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(grant.public_key.raw_bytes());
        let bytes = crate::grant_file::render_authorized_key_toml_for_subject(
            &statement.holder,
            &public_key,
            &content,
            &lillux::time::iso8601_from_unix_secs(self.now),
            &terms,
            self.node_key,
            WildcardPolicy::AllowBootstrap,
            AuthorizedKeySubject::LocalClient,
        )?;
        let target = std::path::PathBuf::from(
            authorized_keys_dir
                .strip_prefix(self.app_root)
                .context("the grant directory is under the app root")?,
        )
        .join(format!("{}.toml", statement.holder));
        let mut log = self.open_settled()?;
        let act = Act {
            kind: TOP_UP_KIND.to_owned(),
            actor: grant.content.identity.clone(),
            subject: Some(grant.content.identity.clone()),
            act: json!({
                "key": format!("fp:{}", statement.holder),
                "added": statement.added.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
                "confirmation": statement.confirmation,
                "statement": signed,
                "authorized_by": digest,
            }),
            writes: vec![FileWrite::put(
                target,
                bytes.into_bytes(),
                Some(grant.source_file_hash.clone()),
            )],
        };
        self.write(&mut log, act).map_err(ActRefusal::Failed)
    }

    fn judge_top_up(
        &self,
        node: &crate::identity::NodeIdentity,
        authorized_keys_dir: &std::path::Path,
        signed: &SignedTopUp,
    ) -> Result<VerifiedAuthorizedKeyGrant, ActRefusal> {
        let statement = &signed.statement;
        let unavailable = || {
            refused(
                "first_holder_key_unavailable",
                format!(
                    "the key {} is not an active first holder's key of this node",
                    statement.holder
                ),
            )
        };
        let trust = ryeos_engine::trust::TrustStore::load_node_registry(self.app_root)
            .map_err(|error| anyhow!("load the node signer registry: {error}"))?;
        let record = trust
            .signer(&statement.holder)
            .filter(|_| ryeos_engine::trust::is_active_operator(&statement.holder, &trust))
            .ok_or_else(unavailable)?;
        let key = record.verifying_key().map_err(|error| anyhow!("{error}"))?;
        let text = statement.signing_text()?;
        if !lillux::signature::verify_signature(&text, &signed.signature, &key) {
            return Err(refused(
                "top_up_signature_invalid",
                "the signature does not verify",
            ));
        }
        let grant = crate::identity::load_verified_authorized_key_unjudged(
            &statement.holder,
            authorized_keys_dir,
            node,
        )
        .map_err(|error| refused("top_up_grant_not_live", format!("{error:#}")))?
        .ok_or_else(|| refused("top_up_grant_not_live", "the holder's key has no grant"))?;
        grant
            .ensure_unexpired(self.now)
            .map_err(|error| refused("top_up_grant_not_live", error.to_string()))?;
        let node_principal = crate::identity::identity_of_key(
            &trust,
            &lillux::crypto::fingerprint(&node.signing_key().public_key()),
        )?;
        if !grant.issued.is_genesis_by(&node_principal) {
            return Err(refused(
                "top_up_not_first_holder",
                "the key's grant is not one the node issued at genesis",
            ));
        }
        if grant.source_file_hash != statement.replaces {
            return Err(refused(
                "top_up_grant_changed",
                "the grant is not the file the statement names",
            ));
        }
        if confirmation_digest(&statement.replaces, &statement.added)? != statement.confirmation {
            return Err(refused(
                "top_up_confirmation_mismatch",
                "the confirmation is not the digest of the capabilities added",
            ));
        }
        if let Some(held) = statement.added.iter().find(|added| {
            grant
                .content
                .capabilities
                .iter()
                .any(|own| own.name == added.name)
        }) {
            return Err(refused(
                "top_up_capability_held",
                format!("the grant already holds {}", held.name),
            ));
        }
        Ok(grant)
    }
}
