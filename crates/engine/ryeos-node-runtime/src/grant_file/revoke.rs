use std::path::Path;

use anyhow::Result;

use crate::grant_revocation::MAX_REVOCATION_REASON_BYTES;
use crate::identity::*;

use super::*;

/// A revocation this node refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyRevokeError {
    #[error(
        "no authorized-key grant exists for fingerprint {fingerprint}, and the revocation ledger \
         holds no tombstone for it; list grants with `ryeos doctor` and name the fingerprint \
         exactly"
    )]
    NotFound { fingerprint: String },
    #[error(
        "only the principal that granted {fingerprint}, or a holder of `ryeos.key.revoke` at scope any, may revoke it"
    )]
    NotGranterOrHolder { fingerprint: String },
    #[error(
        "the configured operator's grant is revoked only offline: stop the node and run \
         `ryeos node authorization revoke --fingerprint <fingerprint> --reason <reason>`"
    )]
    OperatorGrantIsOfflineOnly,
    #[error("a revocation needs a reason of 1 to {MAX_REVOCATION_REASON_BYTES} bytes")]
    BadReason,
}

impl AuthorizedKeyRevokeError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "grant_not_found",
            Self::NotGranterOrHolder { .. } => "grant_revocation_not_permitted",
            Self::OperatorGrantIsOfflineOnly => "grant_is_operator",
            Self::BadReason => "grant_revocation_reason_invalid",
        }
    }
}

/// One grant a revocation withdrew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedAuthorizedKey {
    pub fingerprint: String,
    /// Digest of the revoked grant file; live work is found by it.
    pub grant_digest: String,
    pub revoked_at: String,
    pub revoked_by: String,
    pub reason: String,
    /// The grant file was already gone and its tombstone already written:
    /// this call only confirmed an earlier revocation.
    pub already_revoked: bool,
    /// Fingerprint of the key whose revocation cascaded to this grant.
    pub cascaded_from: Option<String>,
}

pub(crate) fn trimmed_reason(reason: &str) -> Result<&str> {
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > MAX_REVOCATION_REASON_BYTES {
        return Err(AuthorizedKeyRevokeError::BadReason.into());
    }
    Ok(reason)
}

/// Revoke one grant: write its tombstone, then remove the grant file. A crash
/// between the two leaves a tombstoned grant that is already refused, and
/// rerunning finishes the removal. When the grant file is gone and the ledger
/// holds a tombstone for the fingerprint, the call returns that tombstone
/// as `already_revoked`; with neither it fails with
/// [`AuthorizedKeyRevokeError::NotFound`].
pub fn revoke_authorized_key(
    auth_dir: &Path,
    fingerprint: &str,
    reason: &str,
    revoked_by: &str,
    node_identity: &NodeIdentity,
) -> Result<RevokedAuthorizedKey> {
    let reason = trimmed_reason(reason)?;
    let revocations = crate::grant_revocation::revocations_dir(auth_dir);
    let not_found = || AuthorizedKeyRevokeError::NotFound {
        fingerprint: fingerprint.to_owned(),
    };
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Err(not_found().into());
    };
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    let Some(grant) = load_grant_ignoring_revocation(fingerprint, &directory, node_identity)?
    else {
        let earlier = crate::grant_revocation::inspect_tombstones(&revocations, node_identity)?
            .into_iter()
            .find_map(|entry| match entry.state {
                crate::grant_revocation::TombstoneState::Sound(tombstone)
                    if tombstone.fingerprint == fingerprint =>
                {
                    Some(*tombstone)
                }
                _ => None,
            })
            .ok_or_else(not_found)?;
        return Ok(RevokedAuthorizedKey {
            fingerprint: earlier.fingerprint,
            grant_digest: earlier.grant_digest,
            revoked_at: earlier.revoked_at,
            revoked_by: earlier.revoked_by,
            reason: earlier.reason,
            already_revoked: true,
            cascaded_from: None,
        });
    };
    let tombstone = crate::grant_revocation::write_tombstone(
        &revocations,
        fingerprint,
        &grant.source_file_hash,
        revoked_by,
        reason,
        Some(&grant.public_key),
        node_identity,
    )?;
    let name = format!("{fingerprint}.toml");
    let file = directory
        .open_pinned_regular(std::ffi::OsStr::new(&name), false)?
        .ok_or_else(|| anyhow::anyhow!("authorized-key grant disappeared during revocation"))?;
    directory.remove_pinned_regular_if_same(&file)?;
    directory.sync()?;
    Ok(RevokedAuthorizedKey {
        fingerprint: tombstone.fingerprint,
        grant_digest: tombstone.grant_digest,
        revoked_at: tombstone.revoked_at,
        revoked_by: tombstone.revoked_by,
        reason: tombstone.reason,
        already_revoked: false,
        cascaded_from: None,
    })
}

/// One grant a cascading revocation will withdraw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRevocation {
    pub fingerprint: String,
    /// Digest of the grant file on disk now; `None` when the grant is already
    /// gone (a rerun).
    pub grant_digest: Option<String>,
    /// The revoked key this grant is cascaded from; `None` for the target.
    pub cascaded_from: Option<String>,
    /// The key the grant on disk now authorizes, recorded in its tombstone;
    /// `None` when the grant is already gone.
    pub public_key: Option<lillux::crypto::PublicKey>,
}

/// The grants revoking `fingerprint` withdraws: the target first, then, unless
/// `keep_delegates`, every grant it (transitively) granted, in the order they
/// are found. Fingerprints in `protected` are never cascaded to. Reads only.
pub fn plan_revocation_cascade(
    auth_dir: &Path,
    fingerprint: &str,
    keep_delegates: bool,
    protected: &[String],
    node_identity: &NodeIdentity,
) -> Result<Vec<PlannedRevocation>> {
    let inspected = inspect_authorized_keys(auth_dir, node_identity)?;
    let target = inspected.iter().find_map(|entry| match &entry.state {
        GrantFileState::Current(grant) if grant.fingerprint == fingerprint => Some(grant),
        _ => None,
    });
    let mut planned = vec![PlannedRevocation {
        fingerprint: fingerprint.to_owned(),
        grant_digest: target.map(|grant| grant.source_file_hash.clone()),
        cascaded_from: None,
        public_key: target.map(|grant| grant.public_key.clone()),
    }];
    if keep_delegates {
        return Ok(planned);
    }
    let mut frontier = vec![fingerprint.to_owned()];
    while let Some(granter) = frontier.pop() {
        for entry in &inspected {
            let GrantFileState::Current(grant) = &entry.state else {
                continue;
            };
            if !(grant.was_granted_by(&granter) || grant.was_enrolled_under(&granter))
                || protected.contains(&grant.fingerprint)
                || planned
                    .iter()
                    .any(|done| done.fingerprint == grant.fingerprint)
            {
                continue;
            }
            planned.push(PlannedRevocation {
                fingerprint: grant.fingerprint.clone(),
                grant_digest: Some(grant.source_file_hash.clone()),
                cascaded_from: Some(granter.clone()),
                public_key: Some(grant.public_key.clone()),
            });
            frontier.push(grant.fingerprint.clone());
        }
    }
    Ok(planned)
}

/// Revoke `fingerprint` and, unless `keep_delegates`, every grant it
/// (transitively) granted: delegation was bounded by the granter, so the
/// granter's revocation withdraws it. See [`plan_revocation_cascade`] for the
/// order and `protected`. Rerunning converges: delegates still on disk are
/// revoked even when the target was already revoked.
pub fn revoke_authorized_key_cascade(
    auth_dir: &Path,
    fingerprint: &str,
    reason: &str,
    revoked_by: &str,
    keep_delegates: bool,
    protected: &[String],
    node_identity: &NodeIdentity,
) -> Result<Vec<RevokedAuthorizedKey>> {
    let planned = plan_revocation_cascade(
        auth_dir,
        fingerprint,
        keep_delegates,
        protected,
        node_identity,
    )?;
    let mut revoked = Vec::with_capacity(planned.len());
    for step in planned {
        let stated: String = reason.trim().chars().take(512).collect();
        let reason = match &step.cascaded_from {
            None => reason.to_owned(),
            Some(granter) => format!("{stated} (delegate of revoked key {granter})"),
        };
        let mut receipt = revoke_authorized_key(
            auth_dir,
            &step.fingerprint,
            &reason,
            revoked_by,
            node_identity,
        )?;
        receipt.cascaded_from = step.cascaded_from;
        revoked.push(receipt);
    }
    Ok(revoked)
}

/// One grant a revocation withdraws, worked out but not written: the
/// tombstone to write (none when a sound one is there already), the grant
/// file to remove with its digest (none when it is gone already), and the
/// receipt the revocation reports.
#[derive(Debug, Clone)]
pub struct PlannedWithdrawal {
    pub tombstone: Option<crate::grant_revocation::PlannedTombstone>,
    pub grant_file: Option<(std::path::PathBuf, String)>,
    pub receipt: RevokedAuthorizedKey,
}

/// What [`revoke_authorized_key_cascade`] would do, without writing: one
/// [`PlannedWithdrawal`] for each grant [`plan_revocation_cascade`] names,
/// in its order. The act applier writes them.
pub fn plan_revocation_withdrawals(
    auth_dir: &Path,
    fingerprint: &str,
    reason: &str,
    revoked_by: &str,
    keep_delegates: bool,
    protected: &[String],
    node_identity: &NodeIdentity,
) -> Result<Vec<PlannedWithdrawal>> {
    let revocations = crate::grant_revocation::revocations_dir(auth_dir);
    let planned = plan_revocation_cascade(
        auth_dir,
        fingerprint,
        keep_delegates,
        protected,
        node_identity,
    )?;
    let mut withdrawals = Vec::with_capacity(planned.len());
    for step in planned {
        let stated: String = reason.trim().chars().take(512).collect();
        let reason = match &step.cascaded_from {
            None => reason.to_owned(),
            Some(granter) => format!("{stated} (delegate of revoked key {granter})"),
        };
        let reason = trimmed_reason(&reason)?.to_owned();
        let Some(grant_digest) = step.grant_digest else {
            let earlier = crate::grant_revocation::inspect_tombstones(&revocations, node_identity)?
                .into_iter()
                .find_map(|entry| match entry.state {
                    crate::grant_revocation::TombstoneState::Sound(tombstone)
                        if tombstone.fingerprint == step.fingerprint =>
                    {
                        Some(*tombstone)
                    }
                    _ => None,
                })
                .ok_or_else(|| AuthorizedKeyRevokeError::NotFound {
                    fingerprint: step.fingerprint.clone(),
                })?;
            withdrawals.push(PlannedWithdrawal {
                tombstone: None,
                grant_file: None,
                receipt: RevokedAuthorizedKey {
                    fingerprint: earlier.fingerprint,
                    grant_digest: earlier.grant_digest,
                    revoked_at: earlier.revoked_at,
                    revoked_by: earlier.revoked_by,
                    reason: earlier.reason,
                    already_revoked: true,
                    cascaded_from: step.cascaded_from,
                },
            });
            continue;
        };
        let grant_file = Some((
            auth_dir.join(format!("{}.toml", step.fingerprint)),
            grant_digest.clone(),
        ));
        let (tombstone, recorded) = match crate::grant_revocation::read_tombstone(
            &revocations,
            &grant_digest,
            node_identity,
        )? {
            Some(earlier) => (None, earlier),
            None => {
                let planned = crate::grant_revocation::plan_tombstone(
                    &revocations,
                    &step.fingerprint,
                    &grant_digest,
                    revoked_by,
                    &reason,
                    step.public_key.as_ref(),
                    node_identity,
                )?;
                let recorded = planned.tombstone.clone();
                (Some(planned), recorded)
            }
        };
        withdrawals.push(PlannedWithdrawal {
            tombstone,
            grant_file,
            receipt: RevokedAuthorizedKey {
                fingerprint: recorded.fingerprint,
                grant_digest: recorded.grant_digest,
                revoked_at: recorded.revoked_at,
                revoked_by: recorded.revoked_by,
                reason: recorded.reason,
                already_revoked: false,
                cascaded_from: step.cascaded_from,
            },
        });
    }
    Ok(withdrawals)
}

/// What reading one grant file found.
#[derive(Debug, Clone)]
pub enum GrantFileState {
    /// Signed by this node and current; it may still have lapsed.
    Current(Box<VerifiedAuthorizedKeyGrant>),
    /// Signed by this node but of a retired schema or class.
    Stale(AuthorizedKeyError),
    /// Unreadable, unsigned, tampered or malformed.
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct GrantFileInspection {
    /// The file name without its `.toml` suffix (a fingerprint when sound).
    pub name: String,
    pub state: GrantFileState,
}

/// Read every grant file in `auth_dir` and report what each is, without
/// judging expiry and without failing on the first bad file. The doctor uses
/// it to list lapsed, soon-lapsing, stale and invalid grants.
pub fn inspect_authorized_keys(
    auth_dir: &Path,
    node_identity: &NodeIdentity,
) -> Result<Vec<GrantFileInspection>> {
    let Some(directory) = lillux::PinnedDirectory::open(auth_dir)? else {
        return Ok(Vec::new());
    };
    let mut names = directory
        .entries_no_follow()?
        .into_iter()
        .map(|entry| entry.name.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    let mut inspections = Vec::with_capacity(names.len());
    for file_name in names {
        let Some(name) = file_name.strip_suffix(".toml") else {
            inspections.push(GrantFileInspection {
                name: file_name.clone(),
                state: GrantFileState::Invalid(format!(
                    "`{file_name}` is not a `<fingerprint>.toml` grant file"
                )),
            });
            continue;
        };
        let state = match load_verified_authorized_key_from_directory(
            name,
            auth_dir,
            &directory,
            node_identity,
        ) {
            Ok(Some(grant)) => GrantFileState::Current(Box::new(grant)),
            Ok(None) => GrantFileState::Invalid("the grant file vanished while listing".into()),
            Err(error) => match error.downcast::<AuthorizedKeyError>() {
                Ok(stale) => GrantFileState::Stale(stale),
                Err(error) => GrantFileState::Invalid(format!("{error:#}")),
            },
        };
        inspections.push(GrantFileInspection {
            name: name.to_owned(),
            state,
        });
    }
    Ok(inspections)
}
