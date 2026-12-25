//! Test fixtures: the log holds a grant file as it stands.
//!
//! A fixture node writes its grant files directly, and a completion it seals
//! names them. This logs a file's bytes unchanged as one entry, so the log
//! holds the digest the completion's judgement looks for.

use anyhow::{Context as _, Result};
use serde_json::json;

use super::{Act, ActRefusal, Applier, FileWrite};
use crate::identity::PrincipalId;

/// Kind of the entry that records a fixture grant as it stands.
pub const FIXTURE_RECORD_KIND: &str = "fixture_grant_record";

impl Applier<'_> {
    /// Log the file `authorized_keys_dir/<fingerprint>.toml` as it stands,
    /// unless the log already holds its digest. Returns whether an entry was
    /// written.
    pub fn record_grant_as_it_stands(
        &self,
        authorized_keys_dir: &std::path::Path,
        fingerprint: &str,
        actor: &PrincipalId,
    ) -> Result<bool, ActRefusal> {
        let target = authorized_keys_dir.join(format!("{fingerprint}.toml"));
        let bytes = std::fs::read(&target).with_context(|| format!("read {}", target.display()))?;
        let digest = lillux::sha256_hex(&bytes);
        let log = self.open_settled()?;
        if log.grant_position(&digest)?.is_some() {
            return Ok(false);
        }
        let under_root = target
            .strip_prefix(self.app_root)
            .context("the grant directory is under the app root")?
            .to_path_buf();
        let mut log = log;
        let act = Act {
            kind: FIXTURE_RECORD_KIND.to_owned(),
            actor: actor.clone(),
            subject: Some(actor.clone()),
            act: json!({ "key": format!("fp:{fingerprint}") }),
            writes: vec![FileWrite::put(under_root, bytes, Some(digest))],
        };
        self.write(&mut log, act).map_err(ActRefusal::Failed)?;
        Ok(true)
    }
}
