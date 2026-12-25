use anyhow::Result;
use lillux::crypto::PublicKey;
use serde::{Deserialize, Serialize};

use crate::grant_body::{GrantCapability, GrantCondition, GrantContent, Issuance, PrincipalId};
use crate::identity::*;

use super::*;

/// Exact semantic subject of a node-signed authorized-key grant.
///
/// Scope reconciliation must carry this explicitly. Inferring it from the
/// presence of one optional origin field previously made an admitted
/// `remote_node` grant impossible to maintain without reclassifying it.
#[derive(Debug, Clone, Copy)]
pub enum AuthorizedKeySubject<'a> {
    LocalClient,
    RemoteNode {
        origin_site_id: &'a str,
    },
    /// A configured operator key forwarded by another ryeos node. The key
    /// remains the workflow owner, while the node-signed grant constrains the
    /// one source site whose separately admitted node key may co-sign it.
    RemotePrincipal {
        origin_site_id: &'a str,
    },
}

#[derive(Serialize)]
pub(crate) struct AuthorizedKeyGrantBody<'a> {
    pub(crate) schema_version: u32,
    pub(crate) principal_class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) origin_site_id: Option<&'a str>,
    pub(crate) fingerprint: &'a str,
    pub(crate) public_key: String,
    pub(crate) identity: &'a PrincipalId,
    pub(crate) label: &'a str,
    pub(crate) roles: &'a [String],
    pub(crate) conditions: &'a [GrantCondition],
    pub(crate) created_at: &'a str,
    pub(crate) expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ends_at: Option<String>,
    // Tables, so they stay last in the serialized body.
    pub(crate) capabilities: &'a [GrantCapability],
    pub(crate) issued: &'a Issuance,
    pub(crate) authorized_by: &'a AuthorizedBy,
}

/// Just enough of any grant body, current or stale, to name why a stale grant
/// is refused. Deliberately lenient: its job is to read old shapes.
#[derive(Debug, Deserialize)]
pub(crate) struct GrantBodyHeader {
    pub(crate) schema_version: u32,
    #[serde(default)]
    pub(crate) principal_class: Option<String>,
    /// Present only on a grant issued while grants could be narrowed to one
    /// request's arguments, which no node reads any more.
    #[serde(default)]
    pub(crate) offline_constraints: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedAuthorizedKeyGrantBody {
    pub(crate) schema_version: u32,
    pub(crate) principal_class: String,
    #[serde(default)]
    pub(crate) origin_site_id: Option<String>,
    pub(crate) fingerprint: String,
    pub(crate) public_key: String,
    pub(crate) identity: PrincipalId,
    pub(crate) label: String,
    pub(crate) roles: Vec<String>,
    pub(crate) conditions: Vec<GrantCondition>,
    pub(crate) created_at: String,
    pub(crate) expires_at: String,
    #[serde(default)]
    pub(crate) ends_at: Option<String>,
    #[serde(default)]
    pub(crate) capabilities: Vec<GrantCapability>,
    pub(crate) issued: Issuance,
    pub(crate) authorized_by: AuthorizedBy,
}

/// The identity the key `key` (bare hex or `fp:<hex>`) acts for on this node,
/// from the node's ownership resolver: the holder of a grant written for that
/// key, or the issuer of a grant the key passes on.
pub fn identity_of_key(trust: &ryeos_engine::trust::TrustStore, key: &str) -> Result<PrincipalId> {
    trust
        .owner_for(key)
        .map(|owner| owner.principal)
        .map_err(|refusal| {
            anyhow::anyhow!(
                "{}: the identity key {key} acts for cannot be resolved on this node",
                refusal.code()
            )
        })
}

/// One node-signed authorized-key grant after exact descriptor-relative read,
/// signature verification, subject binding, and canonical scope validation.
#[derive(Debug, Clone)]
pub struct VerifiedAuthorizedKeyGrant {
    pub public_key: PublicKey,
    /// Who holds the grant and what it gives.
    pub content: GrantContent,
    pub principal_class: AuthorizedKeyPrincipalClass,
    /// Site to which a remote grant is constrained. For `remote_node`, the
    /// subject key itself authenticates this site when it signs a request. For
    /// `remote_principal`, this is only an allow-list constraint until a
    /// separately admitted source-node key co-signs the exact request.
    pub configured_origin_site_id: Option<String>,
    /// Whole-file digest of the exact signed grant bytes used for this view.
    pub source_file_hash: String,
    pub fingerprint: String,
    /// Who issued the grant and under what.
    pub issued: Issuance,
    pub created_at: String,
    pub expires_at: GrantExpiry,
    /// The recorded end of what the grant gives (Unix seconds), apart from
    /// the lapse of `expires_at`. From it the grant holds only its roles'
    /// leaver roles for each role's data period, then nothing.
    pub ends_at: Option<u64>,
    pub authorized_by: AuthorizedBy,
}

impl VerifiedAuthorizedKeyGrant {
    /// Refuse a grant that has lapsed or ended at `now` (Unix seconds). Every
    /// reader but the role gate's leaver paths judges a grant through this.
    pub fn ensure_unexpired(&self, now: u64) -> Result<(), AuthorizedKeyError> {
        if let Some(ends_at) = self.ends_at.filter(|ends| now >= *ends) {
            return Err(AuthorizedKeyError::Ended {
                fingerprint: self.fingerprint.clone(),
                ended_at: lillux::time::iso8601_from_unix_secs(ends_at),
            });
        }
        self.ensure_unexpired_through_end(now)
    }

    /// [`Self::ensure_unexpired`] for the paths that apply the leaver role:
    /// from a recorded end the grant's standing is the role gate's to judge
    /// (its data period, read from its roles), not its lapse.
    pub fn ensure_unexpired_through_end(&self, now: u64) -> Result<(), AuthorizedKeyError> {
        if self.ends_at.is_some_and(|ends| now >= ends) {
            return Ok(());
        }
        match self.expires_at {
            GrantExpiry::At(secs) if self.expires_at.is_expired_at(now) => {
                Err(AuthorizedKeyError::Expired {
                    fingerprint: self.fingerprint.clone(),
                    expired_at: lillux::time::iso8601_from_unix_secs(secs),
                })
            }
            _ => Ok(()),
        }
    }

    /// Whether the key `principal` (`fp:<hex>` or bare hex) passed this
    /// grant on. An admission was made for the node, so no key passed it on.
    pub fn was_granted_by(&self, principal: &str) -> bool {
        self.issued.was_passed_on_by(principal)
    }

    /// Whether this is a self-enrolled grant bounded by the grant of the key
    /// `principal` (bare hex or `fp:<hex>`): revoking that grant withdraws it.
    pub fn was_enrolled_under(&self, principal: &str) -> bool {
        let bare = principal.strip_prefix("fp:").unwrap_or(principal);
        crate::node_policy::sections::self_enrolment::EnrolmentEvidence::parse(self.evidence())
            .is_some_and(|evidence| evidence.bound_by == bare)
    }

    /// The capability names the service gate reads: the direct capabilities
    /// at scope any with no narrowing. A capability of another scope, a
    /// narrowed one and every capability of a named role are left out, so
    /// the gate admits less than the grant says and never more.
    pub fn gate_scopes(&self) -> Vec<String> {
        self.content.gate_scopes()
    }

    /// What an admission was made under (`admission:<token>`, the
    /// self-enrolment evidence, `genesis`), the token a passed-on grant's
    /// claim redeemed (`admission:<token>`), or empty for any other
    /// passed-on grant.
    pub fn evidence(&self) -> &str {
        self.issued.evidence.as_deref().unwrap_or("")
    }

    /// The grant's display label.
    pub fn label(&self) -> &str {
        &self.content.label
    }
}
