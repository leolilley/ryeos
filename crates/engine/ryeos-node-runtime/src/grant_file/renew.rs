use std::path::Path;

use anyhow::{Result, bail};
use base64::Engine;

use crate::identity::*;

use super::*;

/// A grant that was re-signed with a new expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewedAuthorizedKey {
    /// Digest of the grant generation the renewal superseded.
    pub previous_grant_digest: String,
    /// Digest of the renewed grant file.
    pub grant_digest: String,
    pub previous_expires_at: GrantExpiry,
    pub expires_at: GrantExpiry,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub scopes: Vec<String>,
    pub label: String,
}

/// Re-sign one existing grant with new `terms` (a new expiry and the
/// renewer's provenance), keeping its key, class, origin, scopes, label,
/// granting authority and creation time. Only the principal that granted it
/// (`renewer`, as `fp:<hex>`) or the node operator (`renewer_is_operator`) may
/// renew: the grantee cannot extend its own grant. The configured operator's
/// grant never lapses and is not renewed. A lapsed grant can be renewed.
pub fn renew_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    renewer: &str,
    renewer_is_operator: bool,
    terms: &GrantTerms,
    node_identity: &NodeIdentity,
) -> Result<RenewedAuthorizedKey> {
    // Renewal re-signs through the ending renderer, which does not judge the
    // expiry, so the renewal judges it here.
    if terms.expires_at == GrantExpiry::None {
        return Err(AuthorizedKeyRenewError::ExpiryRequired.into());
    }
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let existing = load_verified_authorized_key_from_directory(
        fingerprint,
        auth_dir,
        &directory,
        node_identity,
    )?
    .ok_or_else(|| AuthorizedKeyRenewError::NotFound {
        fingerprint: fingerprint.to_owned(),
    })?;
    if existing.expires_at == GrantExpiry::None {
        return Err(AuthorizedKeyRenewError::NeverExpires.into());
    }
    if let Some(ends_at) = existing
        .ends_at
        .filter(|ends| lillux::time::unix_secs_now() >= *ends)
    {
        return Err(AuthorizedKeyRenewError::PastEnd {
            fingerprint: fingerprint.to_owned(),
            ended_at: lillux::time::iso8601_from_unix_secs(ends_at),
        }
        .into());
    }
    if !renewer_is_operator && !existing.was_granted_by(renewer) {
        return Err(AuthorizedKeyRenewError::NotGranterOrOperator {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    let subject = grant_subject(&existing)?;
    let public_key_b64 =
        base64::engine::general_purpose::STANDARD.encode(existing.public_key.raw_bytes());
    let signed = render_ending_authorized_key_toml_for_subject(
        fingerprint,
        &public_key_b64,
        &existing.content,
        &existing.created_at,
        &GrantTerms {
            expires_at: terms.expires_at,
            authorized_by: terms.authorized_by.clone(),
            issued: existing.issued.clone(),
        },
        existing.ends_at,
        node_identity.signing_key(),
        WildcardPolicy::Reject,
        subject,
    )?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(
        &directory,
        fingerprint,
        signed.as_bytes(),
        Some(Some(existing.source_file_hash.as_str())),
    )?;
    Ok(RenewedAuthorizedKey {
        previous_grant_digest: existing.source_file_hash.clone(),
        grant_digest: lillux::sha256_hex(signed.as_bytes()),
        previous_expires_at: existing.expires_at,
        expires_at: terms.expires_at,
        principal_class: existing.principal_class,
        scopes: existing.content.capability_names(),
        label: existing.content.label,
    })
}

/// How a grant's subject is written back when it is re-signed.
pub(crate) fn grant_subject(
    grant: &VerifiedAuthorizedKeyGrant,
) -> Result<AuthorizedKeySubject<'_>> {
    Ok(
        match (
            grant.principal_class,
            grant.configured_origin_site_id.as_deref(),
        ) {
            (AuthorizedKeyPrincipalClass::LocalClient, _) => AuthorizedKeySubject::LocalClient,
            (AuthorizedKeyPrincipalClass::RemoteNode, Some(origin_site_id)) => {
                AuthorizedKeySubject::RemoteNode { origin_site_id }
            }
            (AuthorizedKeyPrincipalClass::RemotePrincipal, Some(origin_site_id)) => {
                AuthorizedKeySubject::RemotePrincipal { origin_site_id }
            }
            _ => bail!("a remote authorized-key grant lost its origin site"),
        },
    )
}
