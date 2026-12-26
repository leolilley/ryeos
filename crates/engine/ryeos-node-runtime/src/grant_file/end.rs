use std::path::Path;

use anyhow::Result;
use base64::Engine;

use crate::identity::*;

use super::renew::grant_subject;
use super::*;

/// A grant whose recorded end was set, moved or withdrawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedAuthorizedKey {
    /// Digest of the grant generation the act superseded.
    pub previous_grant_digest: String,
    /// Digest of the re-signed grant file.
    pub grant_digest: String,
    pub previous_ends_at: Option<u64>,
    pub ends_at: Option<u64>,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub roles: Vec<String>,
    pub scopes: Vec<String>,
    pub label: String,
}

/// A recorded end this node refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyEndError {
    #[error("no authorized-key grant exists for fingerprint {fingerprint}")]
    NotFound { fingerprint: String },
    #[error("grant {fingerprint} already ended at {ended_at}; an ended grant is not changed")]
    AlreadyEnded {
        fingerprint: String,
        ended_at: String,
    },
    #[error(
        "the end of this grant is {days_away} days away, and role `{role}` requires at least \
         {notice_days} days of notice before a grant ends"
    )]
    NoticeTooShort {
        role: String,
        notice_days: u64,
        days_away: u64,
    },
}

impl AuthorizedKeyEndError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "grant_not_found",
            Self::AlreadyEnded { .. } => "grant_already_ended",
            Self::NoticeTooShort { .. } => "grant_end_notice_too_short",
        }
    }
}

/// Record, move or withdraw (`ends_at` none) the end of one existing grant,
/// re-signing it with `authorized_by` as its provenance and keeping every
/// other field. `judge` sees the grant as it stands, under the directory lock
/// and before anything is written, and may refuse (the role's notice rule).
/// An ended grant is not changed.
pub fn end_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    ends_at: Option<u64>,
    authorized_by: &AuthorizedBy,
    node_identity: &NodeIdentity,
    judge: impl FnOnce(&VerifiedAuthorizedKeyGrant) -> Result<()>,
) -> Result<EndedAuthorizedKey> {
    let planned = plan_end_authorized_key_toml(
        auth_dir,
        fingerprint,
        ends_at,
        authorized_by,
        node_identity,
        judge,
    )?;
    super::renew::publish_planned(auth_dir, fingerprint, &planned)?;
    Ok(planned.outcome)
}

/// [`end_authorized_key_toml`]'s judgement and signed bytes, writing
/// nothing.
pub fn plan_end_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    ends_at: Option<u64>,
    authorized_by: &AuthorizedBy,
    node_identity: &NodeIdentity,
    judge: impl FnOnce(&VerifiedAuthorizedKeyGrant) -> Result<()>,
) -> Result<PlannedGrant<EndedAuthorizedKey>> {
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let existing = load_verified_authorized_key_from_directory(
        fingerprint,
        auth_dir,
        &directory,
        node_identity,
    )?
    .ok_or_else(|| AuthorizedKeyEndError::NotFound {
        fingerprint: fingerprint.to_owned(),
    })?;
    if let Some(ended) = existing
        .ends_at
        .filter(|ends| lillux::time::unix_secs_now() >= *ends)
    {
        return Err(AuthorizedKeyEndError::AlreadyEnded {
            fingerprint: fingerprint.to_owned(),
            ended_at: lillux::time::iso8601_from_unix_secs(ended),
        }
        .into());
    }
    judge(&existing)?;
    let subject = grant_subject(&existing)?;
    let public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(existing.public_key.raw_bytes());
    let signed = render_ending_authorized_key_toml_for_subject(
        fingerprint,
        &public_key_b64,
        &existing.content,
        &existing.created_at,
        &GrantTerms {
            expires_at: existing.expires_at,
            authorized_by: authorized_by.clone(),
            issued: existing.issued.clone(),
        },
        ends_at,
        node_identity.signing_key(),
        WildcardPolicy::Reject,
        subject,
    )?;
    Ok(PlannedGrant {
        replaces: existing.source_file_hash.clone(),
        outcome: EndedAuthorizedKey {
            previous_grant_digest: existing.source_file_hash.clone(),
            grant_digest: lillux::sha256_hex(signed.as_bytes()),
            previous_ends_at: existing.ends_at,
            ends_at,
            principal_class: existing.principal_class,
            roles: existing.content.roles.clone(),
            scopes: existing.content.capability_names(),
            label: existing.content.label,
        },
        bytes: signed.into_bytes(),
    })
}
