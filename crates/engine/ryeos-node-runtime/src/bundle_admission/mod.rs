//! Which of an installed bundle's command items the node admitted.
//!
//! A bundle's command items register commands. An install admits them by
//! writing one node-signed record per bundle through the act applier: it
//! lists each admitted command item by its name and the digest of its exact
//! signed bytes, and names the identity that installed it. The loader
//! registers a command item only when a record names its digest, so a
//! command placed by hand, or swapped for another file after the install,
//! is refused when the node loads.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use lillux::crypto::PublicKey;
use serde::{Deserialize, Serialize};

use crate::act_applier::{Act, ActRefusal, Admission, Applier, FileWrite};
use crate::authority_log::Envelope;
use crate::grant_body::PrincipalId;
use crate::node_policy::sections::command_registration::CommandRegistrationAuthority;

/// The act kind an install's admission record is written under.
pub const BUNDLE_INSTALL_KIND: &str = "bundle_install";

/// Where the admission records live under the app root.
pub const ADMISSIONS_DIR: &str = ".ryeos/node/bundle-admissions";

/// A record is a short list; anything larger is not one.
const RECORD_MAX_BYTES: u64 = 4 * 1024 * 1024;

const COMMENT_PREFIX: &str = "#";

/// Where a bundle's command items sit under its root.
const COMMANDS_DIR: &str = ".ryeos/node/commands";

/// One admitted command item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedCommand {
    /// The item's path under the bundle's command directory.
    pub item: String,
    /// The digest of the item's exact signed bytes.
    pub digest: String,
}

/// What an install admitted for one bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionRecord {
    pub schema: u32,
    pub bundle: String,
    /// The identity that installed the bundle.
    pub installer: String,
    pub commands: Vec<AdmittedCommand>,
}

/// The record file's path under `app_root`, relative to it.
pub fn record_relative_path(bundle: &str) -> PathBuf {
    PathBuf::from(ADMISSIONS_DIR).join(format!("{bundle}.json"))
}

/// The command items under a bundle root, each with the digest of its bytes,
/// sorted by item path.
pub fn command_items(bundle_root: &Path) -> Result<Vec<AdmittedCommand>> {
    let root = bundle_root.join(COMMANDS_DIR);
    let mut found = Vec::new();
    collect(&root, &root, &mut found)?;
    found.sort_by(|a, b| a.item.cmp(&b.item));
    Ok(found)
}

fn collect(root: &Path, directory: &Path, found: &mut Vec<AdmittedCommand>) -> Result<()> {
    let read = match std::fs::read_dir(directory) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", directory.display()));
        }
    };
    for entry in read {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, found)?;
        } else if kind.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
        {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("read command item {}", path.display()))?;
            let item = path
                .strip_prefix(root)
                .with_context(|| format!("{} is not under {}", path.display(), root.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            found.push(AdmittedCommand {
                item,
                digest: lillux::cas::sha256_hex(&bytes),
            });
        }
    }
    Ok(())
}

/// The digests of the command items `app_root`'s record for `bundle` admits.
/// No record admits nothing. A record that is unreadable, was not signed by
/// `node_key`, or names another bundle also admits nothing.
pub fn admitted_digests(app_root: &Path, bundle: &str, node_key: &PublicKey) -> BTreeSet<String> {
    read_record(app_root, bundle, node_key)
        .map(|record| {
            record
                .commands
                .into_iter()
                .map(|command| command.digest)
                .collect()
        })
        .unwrap_or_default()
}

/// The verified record for `bundle`, or why there is none.
pub fn read_record(app_root: &Path, bundle: &str, node_key: &PublicKey) -> Result<AdmissionRecord> {
    let path = app_root.join(record_relative_path(bundle));
    let bytes = lillux::read_regular_file_bounded_no_follow(&path, RECORD_MAX_BYTES)
        .with_context(|| format!("read {}", path.display()))?;
    let text = std::str::from_utf8(&bytes).context("admission record is not text")?;
    let body = lillux::signature::verified_leading_body(
        lillux::signature::envelope::LineDomain::Item,
        text,
        COMMENT_PREFIX,
        None,
        node_key,
        &lillux::signature::compute_fingerprint(node_key),
    )
    .context("admission record is not signed by this node")?;
    let record: AdmissionRecord =
        serde_json::from_str(body).context("admission record does not parse")?;
    anyhow::ensure!(
        record.bundle == bundle,
        "admission record names bundle `{}`, not `{bundle}`",
        record.bundle
    );
    Ok(record)
}

/// Whether `bundle`'s record under `app_root` lists exactly the command items
/// the bundle at `bundle_root` carries now.
pub fn record_is_current(
    app_root: &Path,
    bundle: &str,
    bundle_root: &Path,
    node_key: &PublicKey,
) -> Result<bool> {
    let current = read_record(app_root, bundle, node_key)
        .ok()
        .map(|record| record.commands);
    Ok(current == Some(command_items(bundle_root)?))
}

/// What an init does about one installed bundle's commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionStatus {
    /// The bundle carries no command item, so there is nothing to admit.
    NoCommands,
    /// The bundle's record lists exactly its command items.
    Current,
    /// The record is missing or lists other items, and the policy names the
    /// bundle: an init admits it.
    WouldAdmit,
    /// The record is missing or lists other items, and the policy does not
    /// name the bundle: no init admits it. Carries the policy's refusal.
    NotAuthorized(String),
}

/// The one test init and the upgrade plan share to decide what happens to
/// `bundle`'s commands.
pub fn admission_status(
    authority: &CommandRegistrationAuthority,
    app_root: &Path,
    bundle: &str,
    bundle_root: &Path,
    node_key: &PublicKey,
) -> Result<AdmissionStatus> {
    if command_items(bundle_root)?.is_empty() {
        return Ok(AdmissionStatus::NoCommands);
    }
    if record_is_current(app_root, bundle, bundle_root, node_key)? {
        return Ok(AdmissionStatus::Current);
    }
    Ok(
        match require_registration_authority(authority, bundle, bundle_root) {
            Ok(()) => AdmissionStatus::WouldAdmit,
            Err(refusal) => AdmissionStatus::NotAuthorized(refusal.to_string()),
        },
    )
}

/// The act that admits every command item `bundle_root` carries for
/// `bundle`, as installed by `installer`; `capabilities` are the ones the
/// install was judged against, kept in the log entry.
pub fn admission_act(
    app_root: &Path,
    node_key: &lillux::crypto::Ed25519SigningKey,
    bundle: &str,
    bundle_root: &Path,
    installer: PrincipalId,
    capabilities: &[String],
) -> Result<Act> {
    let commands = command_items(bundle_root)?;
    let record = AdmissionRecord {
        schema: 1,
        bundle: bundle.to_owned(),
        installer: installer.to_string(),
        commands: commands.clone(),
    };
    let body = serde_json::to_string_pretty(&record).context("serialize admission record")?;
    let signed = lillux::signature::sign_content(&body, node_key, COMMENT_PREFIX, None);
    let relative = record_relative_path(bundle);
    let replaces = std::fs::read(app_root.join(&relative))
        .ok()
        .map(|bytes| lillux::cas::sha256_hex(&bytes));
    Ok(Act {
        kind: BUNDLE_INSTALL_KIND.to_owned(),
        actor: installer,
        subject: None,
        act: serde_json::json!({
            "bundle": bundle,
            "commands": commands,
            "capabilities": capabilities,
        }),
        writes: vec![FileWrite::put(relative, signed.into_bytes(), replaces)],
    })
}

/// The typed refusal of a bundle that carries commands where the node's
/// command-registration policy has no entry for it.
pub const NOT_AUTHORIZED: &str = "bundle_command_registration_not_authorized";

/// Refuse a bundle that carries a command item where the policy has no entry
/// for it.
pub fn require_registration_authority(
    authority: &CommandRegistrationAuthority,
    bundle: &str,
    bundle_root: &Path,
) -> Result<(), ActRefusal> {
    if command_items(bundle_root)?.is_empty() {
        return Ok(());
    }
    authority
        .require_bundle_sources([bundle])
        .map_err(|error| ActRefusal::Refused {
            code: NOT_AUTHORIZED,
            detail: format!("{error:#}"),
        })
}

/// Admit the command items of `bundle`, just installed at `bundle_root`, by
/// writing its admission record as the act of `actor`. A bundle that carries
/// a command the policy has no entry for is refused and nothing is written.
pub fn admit_installed_bundle(
    applier: &Applier<'_>,
    admission: Admission<'_>,
    actor: PrincipalId,
    authority: &CommandRegistrationAuthority,
    bundle: &str,
    bundle_root: &Path,
) -> Result<Envelope, ActRefusal> {
    require_registration_authority(authority, bundle, bundle_root)?;
    let act = admission_act(
        applier.app_root,
        applier.node_key,
        bundle,
        bundle_root,
        actor,
        &[],
    )?;
    applier.apply(admission, act)
}

#[cfg(test)]
mod tests;
