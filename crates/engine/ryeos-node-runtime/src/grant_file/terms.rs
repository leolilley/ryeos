use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::grant_body::{GrantContent, GrantFieldError, Issuance, IssueKind, PrincipalId};

/// Closed create-only publication failure used by online authorization paths.
/// Callers may expose this as a conflict without parsing an anyhow message;
/// all other publication failures remain internal errors.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizedKeyCreateError {
    #[error("authorized-key fingerprint already has a grant")]
    AlreadyExists,
}

/// When a grant stops authenticating its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantExpiry {
    /// The grant states that it does not lapse.
    None,
    /// The grant lapses at this Unix second: from then on it authenticates
    /// nothing.
    At(u64),
}

pub(crate) const GRANT_EXPIRES_NONE: &str = "none";

impl GrantExpiry {
    /// The exact text a grant body carries: `none` or an RFC 3339 UTC time.
    pub fn to_grant_text(self) -> String {
        match self {
            Self::None => GRANT_EXPIRES_NONE.to_owned(),
            Self::At(secs) => lillux::time::iso8601_from_unix_secs(secs),
        }
    }

    pub fn from_grant_text(text: &str) -> Result<Self> {
        if text == GRANT_EXPIRES_NONE {
            return Ok(Self::None);
        }
        let secs = lillux::time::unix_secs_from_iso8601(text).ok_or_else(|| {
            anyhow::anyhow!("authorized-key expires_at must be `none` or an RFC 3339 UTC time")
        })?;
        if lillux::time::iso8601_from_unix_secs(secs) != text {
            bail!("authorized-key expires_at must be written in canonical UTC form");
        }
        Ok(Self::At(secs))
    }

    pub fn is_expired_at(self, now: u64) -> bool {
        matches!(self, Self::At(secs) if now >= secs)
    }
}

/// Who asked for a grant, and the exact signed request that admitted it.
/// The node signs every grant; this records the asking principal's evidence
/// next to that signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedBy {
    /// `fp:<64 hex>` of the key that asked for the grant.
    pub principal: String,
    /// `ryeos-request-v1` content hash of the signed request (or the digest
    /// of the signed claim) that caused the grant. Absent only where no signed
    /// request exists, such as the operator grant written at initialization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<String>,
}

pub(crate) fn is_lower_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl AuthorizedBy {
    /// The grant was asked for by the key `principal_fingerprint` (bare hex,
    /// with or without the `fp:` prefix), through a signed request.
    pub fn principal_request(principal_fingerprint: &str, request_digest: Option<String>) -> Self {
        let bare = principal_fingerprint
            .strip_prefix("fp:")
            .unwrap_or(principal_fingerprint);
        Self {
            principal: format!("fp:{bare}"),
            request_digest,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self
            .principal
            .strip_prefix("fp:")
            .is_some_and(is_lower_sha256_hex)
        {
            bail!("authorized_by.principal must be `fp:` and a SHA-256 fingerprint");
        }
        if let Some(digest) = &self.request_digest
            && !is_lower_sha256_hex(digest)
        {
            bail!("authorized_by.request_digest must be a lowercase SHA-256 digest");
        }
        Ok(())
    }
}

/// The lifetime and provenance every grant is issued with. Every caller
/// states its expiry and issuer; no constructor picks them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTerms {
    pub expires_at: GrantExpiry,
    pub authorized_by: AuthorizedBy,
    pub issued: Issuance,
}

impl GrantTerms {
    /// Fixed far-future terms for fixtures that do not exercise expiry.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests() -> Self {
        Self {
            expires_at: GrantExpiry::At(4_102_444_800),
            authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
            // An admission stands on its own; a fixture that passes a grant
            // on names its issuer.
            issued: Issuance::admission(crate::grant_body::test_identity(), "test-fixture"),
        }
    }
}

/// A requested grant lifetime the node's authorization policy refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantLifetimeError {
    #[error(
        "a grant issued by a holder of role `{role}` may live at most {maximum_secs} seconds; \
         {requested_secs} seconds were requested. Request a shorter lifetime"
    )]
    ExceedsRoleLimit {
        requested_secs: u64,
        maximum_secs: u64,
        role: String,
    },
    #[error("a grant lifetime must be at least one second")]
    Zero,
}

impl GrantLifetimeError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ExceedsRoleLimit { .. } => "grant_lifetime_exceeds_policy",
            Self::Zero => "grant_lifetime_invalid",
        }
    }
}

/// A grant this node will not authenticate, with the cure each refusal names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyError {
    #[error(
        "authorized-key grant {fingerprint} expired at {expired_at}; ask the principal that \
         granted it or the node operator to renew it with `ryeos renew-key`"
    )]
    Expired {
        fingerprint: String,
        expired_at: String,
    },
    #[error(
        "authorized-key grant {fingerprint} ended at {ended_at} and its data period is over; the \
         key holds nothing on this node"
    )]
    Ended {
        fingerprint: String,
        ended_at: String,
    },
    #[error(
        "authorized-key grant {fingerprint} was revoked at {revoked_at} by {revoked_by} ({reason}); \
         a revoked grant stays refused even if its file is put back. To trust the key again, \
         authorize it afresh with `ryeos authorize-client`: a new grant is a new generation"
    )]
    Revoked {
        fingerprint: String,
        grant_digest: String,
        revoked_at: String,
        revoked_by: String,
        reason: String,
    },
    /// [`Self::Revoked`] as its holder is told it, once the request's
    /// signature proved the caller holds the revoked key: who revoked the
    /// grant and why are the revoker's, and stay in the node's log.
    #[error(
        "authorized-key grant {fingerprint} was revoked at {revoked_at} and stays refused. To \
         act on this node again, ask an issuer for a fresh grant"
    )]
    RevokedToHolder {
        fingerprint: String,
        revoked_at: String,
    },
    #[error(
        "authorized-key grant {fingerprint} uses schema_version {seen} but this node admits only \
         {admitted}; re-issue it: remove the grant file and authorize the key again with \
         `ryeos authorize-client`, or run `ryeos node reset authorization` on the stopped node \
         and re-issue every key"
    )]
    StaleSchema {
        fingerprint: String,
        seen: u32,
        admitted: u32,
    },
    #[error(
        "authorized-key grant {fingerprint} has the retired class `{class}`; re-admit the key as \
         `remote_principal`: remove the grant file and authorize the key again with \
         `ryeos authorize-client --origin-site-id <site>`"
    )]
    StaleClass { fingerprint: String, class: String },
    #[error(
        "authorized-key grant {fingerprint} carries offline_constraints, which this node no longer \
         reads: a grant is never narrowed to one request's arguments. Re-issue it without them: \
         remove the grant file and authorize the key again with `ryeos authorize-client`"
    )]
    StaleConstraints { fingerprint: String },
    #[error(
        "authorized-key grant {fingerprint} never expires but is not the configured operator's \
         grant; re-issue it with a bounded lifetime"
    )]
    NeverExpiresNotOperator { fingerprint: String },
    #[error(
        "authorized-key grant {fingerprint}: {source}; re-issue it: remove the grant file and \
         authorize the key again"
    )]
    GrantFieldInvalid {
        fingerprint: String,
        source: GrantFieldError,
    },
    #[error(
        "authorized-key grant {fingerprint} was written by a self-enrolment as an admission, \
         before an enrolled grant was bounded by its owner at every request; it holds nothing now: \
         enrol the key again with `ryeos identity self-enrol`, which replaces this file"
    )]
    EnrolmentPredatesOwnerBound { fingerprint: String },
    #[error(
        "authorized-key grant {fingerprint} was passed on and names a role; a passed-on grant \
         gives capabilities its issuer holds, never a role: re-issue it naming the capabilities"
    )]
    RoleNotPassable { fingerprint: String },
    #[error(
        "authorized-key grant {fingerprint} was written at genesis for identity {holder}, and the \
         key now acts for {owner}; a genesis grant is not carried to another identity. Grant that \
         identity's key what it should hold by an act"
    )]
    GenesisHolderMoved {
        fingerprint: String,
        holder: String,
        owner: String,
    },
}

impl AuthorizedKeyError {
    /// The grant field a [`Self::GrantFieldInvalid`] refusal names.
    pub fn field(&self) -> Option<&str> {
        match self {
            Self::GrantFieldInvalid { source, .. } => Some(&source.field),
            _ => None,
        }
    }

    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Expired { .. } => "grant_expired",
            Self::Ended { .. } => "grant_ended",
            Self::Revoked { .. } | Self::RevokedToHolder { .. } => "grant_revoked",
            Self::StaleSchema { .. } => "grant_schema_stale",
            Self::StaleClass { .. } => "grant_class_stale",
            Self::StaleConstraints { .. } => "grant_constraints_retired",
            Self::NeverExpiresNotOperator { .. } => "grant_never_expires_not_operator",
            Self::GrantFieldInvalid { .. } => "grant_field_invalid",
            Self::EnrolmentPredatesOwnerBound { .. } => "enrolment_predates_owner_bound",
            Self::RoleNotPassable { .. } => "issue_role_not_passable",
            Self::GenesisHolderMoved { .. } => "genesis_holder_moved",
        }
    }
}

/// A grant written at genesis stands for the identity it names. When the
/// key now acts for another identity (a record pinned later put it under
/// another principal), the grant is refused, not carried over. `owner` is
/// the key's identity now; `None` where the node resolves none.
pub fn refuse_moved_genesis_holder(
    fingerprint: &str,
    content: &GrantContent,
    issued: &Issuance,
    owner: Option<&PrincipalId>,
) -> Result<(), AuthorizedKeyError> {
    let genesis = issued.kind == IssueKind::Admission
        && issued.evidence.as_deref() == Some(crate::grant_body::GENESIS_EVIDENCE);
    match owner {
        Some(owner) if genesis && *owner != content.identity => {
            Err(AuthorizedKeyError::GenesisHolderMoved {
                fingerprint: fingerprint.to_owned(),
                holder: content.identity.to_string(),
                owner: owner.to_string(),
            })
        }
        _ => Ok(()),
    }
}

/// A renewal this node refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizedKeyRenewError {
    #[error("no authorized-key grant exists for fingerprint {fingerprint}")]
    NotFound { fingerprint: String },
    #[error(
        "only the principal that granted {fingerprint}, or a holder of `ryeos.key.renew` at scope any, \
         may renew it; the grantee cannot renew its own grant"
    )]
    NotGranterOrHolder { fingerprint: String },
    #[error("the configured operator's grant never expires and is not renewed")]
    NeverExpires,
    #[error(
        "the renewing principal no longer holds the scope `{scope}` of grant {fingerprint}; \
         renew it as a holder of `ryeos.key.renew` that covers it, or re-issue the grant with narrower scopes"
    )]
    ScopesNoLongerCovered { fingerprint: String, scope: String },
    #[error(
        "grant {fingerprint} ended at {ended_at} and is not renewed past its end; issue a new \
         grant instead"
    )]
    PastEnd {
        fingerprint: String,
        ended_at: String,
    },
    #[error("a renewal must give the grant an expiry; `none` is not a lifetime")]
    ExpiryRequired,
}

impl AuthorizedKeyRenewError {
    /// Stable machine-readable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "grant_not_found",
            Self::NotGranterOrHolder { .. } => "grant_renewal_not_permitted",
            Self::NeverExpires => "grant_never_expires",
            Self::ScopesNoLongerCovered { .. } => "grant_renewal_scopes_not_covered",
            Self::PastEnd { .. } => "grant_renewal_past_end",
            Self::ExpiryRequired => "grant_renewal_expiry_required",
        }
    }
}
