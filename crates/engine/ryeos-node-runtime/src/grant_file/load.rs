use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::grant_body::{GrantContent, GrantFieldError};
use crate::identity::*;

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyTransition {
    pub previous_principal_class: Option<AuthorizedKeyPrincipalClass>,
    pub previous_origin_site_id: Option<String>,
    pub principal_class: AuthorizedKeyPrincipalClass,
    pub origin_site_id: Option<String>,
}

/// Load one exact node-signed authorized-key grant that has not lapsed.
/// Absence is distinct from malformed or unverifiable content: callers may
/// treat absence as no prior grant, but must never fold corrupt authority into
/// an empty grant. A lapsed grant fails with [`AuthorizedKeyError::Expired`].
pub fn load_verified_authorized_key(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    load_verified_authorized_key_at(
        fingerprint,
        auth_dir,
        node_identity,
        lillux::time::unix_secs_now(),
    )
}

/// [`load_verified_authorized_key`] judged at an explicit `now` (Unix seconds).
pub fn load_verified_authorized_key_at(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
    now: u64,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(grant) = load_verified_authorized_key_unjudged(fingerprint, auth_dir, node_identity)?
    else {
        return Ok(None);
    };
    grant.ensure_unexpired(now)?;
    Ok(Some(grant))
}

/// Load one exact node-signed grant that has not lapsed, letting a grant past
/// its recorded end through. Only the role gate's paths that apply the leaver
/// role read this way, each beside `role_gate::content_at`; every other reader
/// uses [`load_verified_authorized_key`], which refuses an ended grant.
pub fn load_grant_through_end(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(grant) = load_verified_authorized_key_unjudged(fingerprint, auth_dir, node_identity)?
    else {
        return Ok(None);
    };
    grant.ensure_unexpired_through_end(lillux::time::unix_secs_now())?;
    Ok(Some(grant))
}

/// Load one exact node-signed grant without judging its expiry. Request
/// authentication uses it to verify the caller's signature first, so only the
/// holder of the key learns that its grant lapsed; renewal and inspection use
/// it because they act on lapsed grants. Every other reader must use
/// [`load_verified_authorized_key`].
pub fn load_verified_authorized_key_unjudged(
    fingerprint: &str,
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Ok(None);
    };
    load_verified_authorized_key_from_directory(fingerprint, auth_dir, &directory, node_identity)
}

/// The funnel every grant read passes through: the verified grant, unless its
/// digest has a revocation tombstone, which refuses it with
/// [`AuthorizedKeyError::Revoked`] whatever the file's own signature says.
pub(crate) fn load_verified_authorized_key_from_directory(
    fingerprint: &str,
    auth_dir: &Path,
    directory: &lillux::PinnedDirectory,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let Some(grant) = load_grant_ignoring_revocation(fingerprint, directory, node_identity)? else {
        return Ok(None);
    };
    if let Some(tombstone) = crate::grant_revocation::read_tombstone(
        &crate::grant_revocation::revocations_dir(auth_dir),
        &grant.source_file_hash,
        node_identity,
    )? {
        return Err(AuthorizedKeyError::Revoked {
            fingerprint: fingerprint.to_owned(),
            grant_digest: tombstone.grant_digest,
            revoked_at: tombstone.revoked_at,
            revoked_by: tombstone.revoked_by,
            reason: tombstone.reason,
        }
        .into());
    }
    Ok(Some(grant))
}

/// Read and verify one grant file without consulting the revocation ledger.
/// Only the funnel above and revocation itself (which must read a grant it
/// already tombstoned, to finish removing it) may call this.
pub(crate) fn load_grant_ignoring_revocation(
    fingerprint: &str,
    directory: &lillux::PinnedDirectory,
    node_identity: &NodeIdentity,
) -> Result<Option<VerifiedAuthorizedKeyGrant>> {
    let name = format!("{fingerprint}.toml");
    let Some(file) = directory.open_regular(std::ffi::OsStr::new(&name), false)? else {
        directory.ensure_path_binding()?;
        return Ok(None);
    };
    let observation = lillux::observe_open_regular_file(&file)?;
    let bytes = lillux::read_open_regular_file_stable_bounded(&file, &observation, 1024 * 1024)?;
    directory.ensure_regular_entry_matches(std::ffi::OsStr::new(&name), Some(&file))?;
    directory.ensure_path_binding()?;
    grant_from_bytes(fingerprint, &bytes, node_identity).map(Some)
}

/// The grant `bytes` hold, read and verified exactly as a grant file named
/// `<fingerprint>.toml` is read, without judging its expiry or revocation:
/// the last-holder check reads an act's own grant writes through it before
/// they are on disk.
pub(crate) fn grant_from_bytes(
    fingerprint: &str,
    bytes: &[u8],
    node_identity: &NodeIdentity,
) -> Result<VerifiedAuthorizedKeyGrant> {
    let raw = std::str::from_utf8(bytes).context("authorized-key grant is not UTF-8")?;
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(raw, "#", None, false)?;
    let header = header.ok_or_else(|| anyhow::anyhow!("unsigned key file"))?;
    if header.signer_fingerprint != node_identity.fingerprint() {
        bail!("wrong signer");
    }
    let actual_hash = lillux::sha256_hex(body.as_bytes());
    if actual_hash != header.content_hash {
        bail!("tampered key file");
    }
    lillux::signature::envelope::verify_field(
        node_identity.verifying_key(),
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
    )
    .map_err(|refusal| {
        let advice = ryeos_engine::trust::old_form_advice(refusal.code())
            .map(|advice| format!(": {advice}"))
            .unwrap_or_default();
        anyhow::anyhow!(
            "authorized-key signature refused: {}{advice}",
            refusal.code()
        )
    })?;

    let header: GrantBodyHeader = toml::from_str(&body)
        .map_err(|error| anyhow::anyhow!("invalid authorized-key grant body: {error}"))?;
    if header.schema_version != AUTHORIZED_KEY_SCHEMA_VERSION {
        if header.principal_class.as_deref() == Some("remote_operator") {
            return Err(AuthorizedKeyError::StaleClass {
                fingerprint: fingerprint.to_owned(),
                class: "remote_operator".to_owned(),
            }
            .into());
        }
        return Err(AuthorizedKeyError::StaleSchema {
            fingerprint: fingerprint.to_owned(),
            seen: header.schema_version,
            admitted: AUTHORIZED_KEY_SCHEMA_VERSION,
        }
        .into());
    }
    if header.offline_constraints.is_some() {
        return Err(AuthorizedKeyError::StaleConstraints {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    let field_refusal = |source: GrantFieldError| AuthorizedKeyError::GrantFieldInvalid {
        fingerprint: fingerprint.to_owned(),
        source,
    };
    let table: toml::Table = toml::from_str(&body)
        .map_err(|error| anyhow::anyhow!("invalid authorized-key grant body: {error}"))?;
    crate::grant_body::check_body_keys(&table).map_err(field_refusal)?;
    let grant: RetainedAuthorizedKeyGrantBody = toml::from_str(&body)
        .map_err(|error| anyhow::anyhow!("invalid authorized-key grant body: {error}"))?;
    if grant.schema_version != AUTHORIZED_KEY_SCHEMA_VERSION {
        bail!("authorized-key grant schema_version changed while it was read");
    }
    let (principal_class, configured_origin_site_id) = match grant.principal_class.as_str() {
        "local_client" => {
            if grant.origin_site_id.is_some() {
                bail!("local_client authorized-key grant cannot carry origin_site_id");
            }
            (AuthorizedKeyPrincipalClass::LocalClient, None)
        }
        "remote_node" => {
            let site_id = grant.origin_site_id.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "remote_node authorized-key grant has no authenticated origin_site_id"
                )
            })?;
            validate_canonical_site_id(site_id)?;
            (
                AuthorizedKeyPrincipalClass::RemoteNode,
                Some(site_id.to_owned()),
            )
        }
        "remote_principal" => {
            let site_id = grant.origin_site_id.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "remote_principal authorized-key grant has no authenticated origin_site_id"
                )
            })?;
            validate_canonical_site_id(site_id)?;
            (
                AuthorizedKeyPrincipalClass::RemotePrincipal,
                Some(site_id.to_owned()),
            )
        }
        "remote_operator" => {
            return Err(AuthorizedKeyError::StaleClass {
                fingerprint: fingerprint.to_owned(),
                class: "remote_operator".to_owned(),
            }
            .into());
        }
        other => bail!("unknown authorized-key principal_class '{other}'"),
    };
    if grant.fingerprint != fingerprint {
        bail!("fingerprint mismatch");
    }
    // The refusal is the typed RoleKeyRefusal itself, so a caller reads its
    // code from the error rather than from the message.
    let public =
        lillux::crypto::admit_tagged(&grant.public_key, lillux::crypto::role::AUTHORIZED_KEY)?;
    let public_key = public.clone();
    let computed = public.fingerprint().to_hex();
    if computed != fingerprint {
        bail!(
            "authorized-key grant public key computes to fingerprint {computed}, not {fingerprint}"
        );
    }
    let content = GrantContent {
        identity: grant.identity,
        label: grant.label,
        roles: grant.roles,
        capabilities: grant.capabilities,
        conditions: grant.conditions,
    };
    content.validate().map_err(field_refusal)?;
    grant.issued.validate().map_err(field_refusal)?;
    // A self-enrolment written as an admission has no bound to its owner.
    if grant.issued.kind == crate::grant_body::IssueKind::Admission
        && grant.issued.evidence.as_deref().is_some_and(|evidence| {
            evidence.starts_with(crate::node_policy::sections::self_enrolment::EVIDENCE_PREFIX)
        })
    {
        return Err(AuthorizedKeyError::EnrolmentPredatesOwnerBound {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    if !crate::grant_body::passes_on_no_role(&grant.issued, &content) {
        return Err(AuthorizedKeyError::RoleNotPassable {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    if grant.created_at.trim().is_empty() {
        bail!("authorized-key grant audit fields must not be empty");
    }
    grant.authorized_by.validate()?;
    let expires_at = GrantExpiry::from_grant_text(&grant.expires_at)
        .map_err(|error| field_refusal(GrantFieldError::new("expires_at", format!("{error:#}"))))?;
    let ends_at = grant
        .ends_at
        .as_deref()
        .map(|text| match GrantExpiry::from_grant_text(text) {
            Ok(GrantExpiry::At(secs)) => Ok(secs),
            Ok(GrantExpiry::None) => Err(anyhow::anyhow!("must be an RFC 3339 UTC time")),
            Err(error) => Err(error),
        })
        .transpose()
        .map_err(|error| field_refusal(GrantFieldError::new("ends_at", format!("{error:#}"))))?;
    Ok(VerifiedAuthorizedKeyGrant {
        public_key,
        content,
        principal_class,
        configured_origin_site_id,
        source_file_hash: lillux::sha256_hex(bytes),
        fingerprint: grant.fingerprint,
        issued: grant.issued,
        created_at: grant.created_at,
        expires_at,
        ends_at,
        authorized_by: grant.authorized_by,
    })
}
