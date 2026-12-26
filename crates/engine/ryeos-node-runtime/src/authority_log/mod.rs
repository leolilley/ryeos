//! The node's authority log: one node-signed hash chain of every act that
//! changes who may do what on the node.
//!
//! Each entry has an envelope (sequence, previous envelope hash, body digest,
//! time, kind) and a body (actor identity, subject identity, the act, the
//! before and after digests). The chain is the envelopes: a body is needed
//! only to check its own digest, so bodies past the body window are removed
//! and the chain still verifies. The head names the last envelope and is
//! signed by the node key; a client pins it and detects a rollback or a fork
//! ([`pin`]). Envelopes past the envelope window are dropped behind a
//! checkpoint entry that names the last dropped envelope's hash ([`trim`]).
//!
//! The log is written by its writers alone: [`AuthorityLog::append`] is
//! called by the node's genesis and by the one act applier.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::grant_body::PrincipalId;

pub mod dropped;
pub mod examine;
mod grant_keep;
pub mod node_policies;
pub mod node_roles;
pub mod pin;
pub mod position;
pub mod repair;
pub mod scan;
mod store;
pub mod trim;

pub use store::{AuthorityLog, FirstWindow};

/// The `prev` of the first entry a log ever holds.
pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The kind of a checkpoint entry.
pub const CHECKPOINT_KIND: &str = "checkpoint";

/// Where a node's log lives.
pub fn authority_log_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/authority-log")
}

/// The public part of an entry: every identity on the node may read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub seq: u64,
    /// The hash of the previous envelope, or [`GENESIS_PREV`].
    pub prev: String,
    /// The digest of this entry's body.
    pub entry_digest: String,
    /// Unix seconds.
    pub time: u64,
    pub kind: String,
}

impl Envelope {
    /// The hash the next envelope names as its `prev`.
    pub fn hash(&self) -> Result<String> {
        digest_of(self)
    }
}

/// What an act did: read only by its parties and by a scope-any holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    /// The identity that performed the act.
    pub actor: PrincipalId,
    /// The identity whose grant, role or install the act changes; none for
    /// an act on the node's own state (a policy generation, a role item).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<PrincipalId>,
    pub act: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl Body {
    /// The identities that may read this body besides a scope-any holder.
    pub fn parties(&self) -> Vec<&PrincipalId> {
        std::iter::once(&self.actor)
            .chain(
                self.subject
                    .as_ref()
                    .filter(|subject| **subject != self.actor),
            )
            .collect()
    }

    pub fn digest(&self) -> Result<String> {
        digest_of(self)
    }
}

/// One stored entry. `body` is `None` once the body window removed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub envelope: Envelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
}

/// A reader's view of one body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyRead<'a> {
    Body(&'a Body),
    /// The reader is neither a party nor a holder that reaches every party.
    Refused,
    /// The body window removed it: no reader gets it.
    NotRetained,
}

impl Entry {
    /// The body as `may_read` answers for its parties. `may_read` is the
    /// node's one check, judging the reader at each party's ownership.
    pub fn read_body(&self, may_read: impl Fn(&[&PrincipalId]) -> bool) -> BodyRead<'_> {
        match &self.body {
            None => BodyRead::NotRetained,
            Some(body) if may_read(&body.parties()) => BodyRead::Body(body),
            Some(_) => BodyRead::Refused,
        }
    }
}

/// What a checkpoint entry's act holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The last dropped envelope's sequence.
    pub trimmed_through: u64,
    /// That envelope's hash: the first kept envelope's `prev`.
    pub trimmed_hash: String,
    pub trimmed_count: u64,
    pub trimmed_from_time: u64,
    pub trimmed_to_time: u64,
    /// The envelope window the trim applied, in seconds.
    pub envelope_window_secs: u64,
    /// The newest entry of every grant still in force whose envelope this
    /// checkpoint or an earlier one dropped. A grant's position is found here
    /// once its envelope is gone. Always written, empty when there is none.
    pub retained: Vec<Retained>,
}

/// One grant's newest entry, kept past the envelope window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retained {
    pub seq: u64,
    pub envelope_hash: String,
    /// The grant's key, as the act names it.
    pub key: String,
    /// The digest of the grant file the entry issued.
    pub after: String,
}

/// The node-signed head of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadBody {
    pub seq: u64,
    pub envelope_hash: String,
    /// Unix seconds when the head was signed.
    pub time: u64,
    /// The envelope window in force when the head was signed, in seconds.
    pub envelope_window_secs: u64,
    /// The node-space role files as they stand once the head's acts are
    /// published, by name and digest ([`node_roles`]). Absent only on a head
    /// signed before the node recorded them; opening the log to write signs
    /// a head that records them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_roles: Option<std::collections::BTreeMap<String, String>>,
    /// The node policy generation's files as they stand once the head's acts
    /// are published, by name and digest ([`node_policies`]). Absent only on
    /// a head signed before the node recorded them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_policies: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHead {
    pub body: HeadBody,
    /// `ed25519:<base64>` by the node key over the domain and the canonical
    /// body.
    pub signature: String,
}

impl SignedHead {
    pub fn sign(body: HeadBody, key: &lillux::crypto::Ed25519SigningKey) -> Result<Self> {
        let signature = key.sign(&head_message(&body)?);
        Ok(Self {
            body,
            signature: crate::node_genesis::encode_signature(&signature),
        })
    }

    /// Verify the head under the node key.
    pub fn verify(&self, node_key: &lillux::crypto::PublicKey) -> Result<(), LogError> {
        let signature = decode_signature(&self.signature).ok_or(LogError::HeadUnsigned)?;
        let message = head_message(&self.body).map_err(|_| LogError::HeadUnsigned)?;
        node_key
            .verify(&message, &signature)
            .map_err(|_| LogError::HeadUnsigned)
    }
}

fn head_message(body: &HeadBody) -> Result<Vec<u8>> {
    let mut message = lillux::signature::domains::AUTHORITY_LOG_HEAD_DOMAIN
        .as_bytes()
        .to_vec();
    message.push(b'\n');
    message.extend(lillux::canonical_json(&serde_json::to_value(body)?)?.into_bytes());
    Ok(message)
}

fn decode_signature(encoded: &str) -> Option<lillux::crypto::KeySignature> {
    lillux::crypto::TaggedSignature::parse_ed25519(encoded).ok()
}

fn digest_of<T: Serialize>(value: &T) -> Result<String> {
    let canonical =
        lillux::canonical_json(&serde_json::to_value(value)?).context("canonical form")?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

/// A log that cannot be trusted as it stands. Each has a typed code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogError {
    /// The stored chain does not verify; the node does not write to it.
    #[error("authority_log_chain_broken: at seq {seq}: {reason}")]
    ChainBroken { seq: u64, reason: String },
    /// The head's signature is not the node's.
    #[error("authority_log_head_unsigned: the head is not signed by this node")]
    HeadUnsigned,
    /// A checkpoint is stored in a shape this build does not read.
    #[error(
        "authority_log_checkpoint_old_form: the checkpoint at seq {seq} was written by an older build ({reason}); set this node up again"
    )]
    CheckpointOldForm { seq: u64, reason: String },
}

impl LogError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ChainBroken { .. } => "authority_log_chain_broken",
            Self::HeadUnsigned => "authority_log_head_unsigned",
            Self::CheckpointOldForm { .. } => "authority_log_checkpoint_old_form",
        }
    }
}

#[cfg(test)]
mod tests;
