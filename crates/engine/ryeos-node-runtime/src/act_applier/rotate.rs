//! A key's rotation moves its grant to the new key as one logged act.
//!
//! The act removes the old key's grant file and puts the new key's, and
//! the log's entry names the new file's digest, so the position a signed
//! request later names for that grant is found in the log.

use anyhow::{Context as _, Result};
use base64::Engine as _;
use serde_json::json;

use super::{Act, ActRefusal, Applier, FileWrite};
use crate::authority_log::Envelope;
use crate::grant_body::GrantContent;
use crate::identity::{
    AuthorizedKeyPrincipalClass, AuthorizedKeySubject, GrantTerms, PrincipalId,
    VerifiedAuthorizedKeyGrant, WildcardPolicy,
};

/// Kind of the log entry a rotation writes.
pub const ROTATE_KIND: &str = "grant_rotate";

/// The grant a rotation issues to the new key, and the one it retires.
pub struct GrantRotation<'a> {
    /// The retiring grant, as the node verified it.
    pub old: &'a VerifiedAuthorizedKeyGrant,
    /// The new key and its fingerprint (bare hex).
    pub new_public_key: &'a lillux::crypto::PublicKey,
    pub new_fingerprint: &'a str,
    pub content: &'a GrantContent,
    pub terms: &'a GrantTerms,
    /// The digest of the signed request that asked for the rotation.
    pub request_digest: &'a str,
}

impl Applier<'_> {
    /// Remove the old key's grant and issue the new key's, as one act.
    ///
    /// The new grant is the entry's last file, so the log's position for that
    /// grant digest is this entry. Nothing is written when the log refuses.
    pub fn rotate_grant(
        &self,
        authorized_keys_dir: &std::path::Path,
        rotation: &GrantRotation<'_>,
    ) -> Result<Envelope, ActRefusal> {
        // One take for the whole act: the log is opened and written below
        // without taking it again.
        let _held = super::act_lock::take(self.app_root).map_err(ActRefusal::Failed)?;
        // The rotation keeps what the grant was, as it keeps its content.
        let site = rotation.old.configured_origin_site_id.as_deref();
        let subject = match (rotation.old.principal_class, site) {
            (AuthorizedKeyPrincipalClass::LocalClient, _) => AuthorizedKeySubject::LocalClient,
            (AuthorizedKeyPrincipalClass::RemoteNode, Some(origin_site_id)) => {
                AuthorizedKeySubject::RemoteNode { origin_site_id }
            }
            (AuthorizedKeyPrincipalClass::RemotePrincipal, Some(origin_site_id)) => {
                AuthorizedKeySubject::RemotePrincipal { origin_site_id }
            }
            (class, None) => {
                return Err(ActRefusal::Failed(anyhow::anyhow!(
                    "the retiring {} grant names no site",
                    class.as_str()
                )));
            }
        };
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(rotation.new_public_key.raw_bytes());
        let bytes = crate::grant_file::render_authorized_key_toml_for_subject(
            rotation.new_fingerprint,
            &public_key,
            rotation.content,
            &lillux::time::iso8601_from_unix_secs(self.now),
            rotation.terms,
            self.node_key,
            WildcardPolicy::AllowBootstrap,
            subject,
        )?;
        let under_root = std::path::PathBuf::from(
            authorized_keys_dir
                .strip_prefix(self.app_root)
                .context("the grant directory is under the app root")?,
        );
        let actor: PrincipalId = rotation.old.content.identity.clone();
        let mut log = self.open_settled()?;
        let act = Act {
            kind: ROTATE_KIND.to_owned(),
            actor: actor.clone(),
            subject: Some(actor),
            act: json!({
                "retired": format!("fp:{}", rotation.old.fingerprint),
                "retired_public_key": rotation.old.public_key.to_tagged_string(),
                "retired_grant_digest": rotation.old.source_file_hash,
                "issued": format!("fp:{}", rotation.new_fingerprint),
                "authorized_by": rotation.request_digest,
            }),
            writes: vec![
                FileWrite::remove(
                    under_root.join(format!("{}.toml", rotation.old.fingerprint)),
                    rotation.old.source_file_hash.clone(),
                ),
                FileWrite::put(
                    under_root.join(format!("{}.toml", rotation.new_fingerprint)),
                    bytes.into_bytes(),
                    None,
                ),
            ],
        };
        let mut act = act;
        self.judge_last_holder(std::slice::from_mut(&mut act))?;
        self.write(&mut log, act).map_err(ActRefusal::Failed)
    }
}
