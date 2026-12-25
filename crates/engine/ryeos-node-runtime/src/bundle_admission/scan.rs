//! What an install of every bundle on the node would do: which command
//! bundles an installer admits, which it cannot and why, and the step that
//! repairs each. Init and the upgrade plan both read the node through this
//! one scan.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Result;
use lillux::crypto::PublicKey;
use ryeos_runtime::CommandRegistrationPolicy;

use super::{
    AdmissionStatus, CAPABILITY_MISSING, Installer, InstallerGrant, Unavailability,
    admission_status, command_items, first_holder_key, installer_if_granted, judge_installer,
    record_is_current,
};
use crate::act_applier::ActRefusal;

/// The code of a bundle left unadmitted because the installer holds no usable
/// grant at all.
pub const INSTALLER_GRANT_UNAVAILABLE: &str = "bundle_installer_grant_unavailable";

/// A bundle whose commands stay set aside: the typed code, what refused it,
/// and the step that repairs it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BundleNotAdmitted {
    pub bundle: String,
    pub code: String,
    pub reason: String,
    pub repair: String,
}

impl BundleNotAdmitted {
    /// An installer that lacks a capability a command needs.
    pub fn capability_missing(bundle: String, reason: String) -> Self {
        Self {
            bundle,
            code: CAPABILITY_MISSING.to_owned(),
            reason,
            repair: "give the installer the capability named, then run `ryeos bundle install` for the bundle; until then none of its commands register".to_owned(),
        }
    }

    /// The applier's refusal of an admission act.
    pub fn from_refusal(bundle: String, refusal: &ActRefusal) -> Self {
        match refusal {
            ActRefusal::Refused { code, .. } if *code == CAPABILITY_MISSING => {
                Self::capability_missing(bundle, refusal.to_string())
            }
            ActRefusal::Refused { code, .. } => Self {
                bundle,
                code: (*code).to_owned(),
                reason: refusal.to_string(),
                repair: "the refusal names what the installer lacks; correct it, then run `ryeos bundle install` for the bundle".to_owned(),
            },
            _ => Self {
                bundle,
                code: "bundle_admission_refused".to_owned(),
                reason: refusal.to_string(),
                repair: "run `ryeos bundle install` for the bundle once the reason is corrected"
                    .to_owned(),
            },
        }
    }
}

/// The step that repairs a first holder with no usable grant. `genesis` is
/// whether the key is the one the node's first run named, whose grant
/// `ryeos renew-key` does not renew; `other` is the key of another identity
/// whose grant holds what the commands need, when there is one.
pub fn unavailable_repair(why: Unavailability, genesis: bool, other: Option<&str>) -> String {
    let tail = "; until then none of the bundle's commands register";
    let Some(other) = other else {
        return format!(
            "no other identity on this node holds a usable grant, so nothing can install these commands, and a lost grant file of the only holder cannot be recovered with ryeos today{tail}"
        );
    };
    let reinstall = format!(
        "{other}, whose grant holds the capabilities the commands need, re-installs the bundle with `ryeos bundle install` or gives the first holder's key a new grant with `ryeos authorize-client`"
    );
    match (why, genesis) {
        (Unavailability::Lapsed, false) => format!(
            "the identity that granted it renews it with `ryeos renew-key` (a holder cannot renew its own grant){tail}"
        ),
        (Unavailability::Lapsed, true) => {
            format!("the first holder's genesis grant cannot be renewed; {reinstall}{tail}")
        }
        (Unavailability::Absent | Unavailability::Revoked, _) => format!("{reinstall}{tail}"),
    }
}

/// The installers other than `except` and the node's own key whose grants
/// still load: the identities that could install a bundle in its place.
fn other_installers(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    except: &str,
) -> Vec<(String, Installer)> {
    let dir = ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).authorized_keys_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(key) = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|key| {
                *key != except
                    && *key != node.fingerprint()
                    && path.extension().is_some_and(|ext| ext == "toml")
            })
        else {
            continue;
        };
        if let Ok(InstallerGrant::Held(installer)) = installer_if_granted(app_root, node, key, true)
        {
            found.push((key.to_owned(), installer));
        }
    }
    found
}

/// The result of reading every installed bundle against one installer.
pub struct Scan {
    /// The installer, when the node holds a usable grant for the key.
    pub installer: Option<Installer>,
    /// Bundles whose commands this installer admits.
    pub would_admit: Vec<String>,
    /// Bundles whose commands stay set aside.
    pub not_admitted: Vec<BundleNotAdmitted>,
    /// Bundles with commands whose record already lists them as admitted.
    pub current: Vec<String>,
}

/// Read each of `bundles` against the installer acting through `holder_key`.
pub fn scan_installed_bundles(
    app_root: &Path,
    node: &crate::identity::NodeIdentity,
    node_key: &PublicKey,
    holder_key: &str,
    policy: &CommandRegistrationPolicy,
    bundles: &BTreeSet<String>,
) -> Result<Scan> {
    let bundle_root = |name: &str| {
        app_root
            .join(ryeos_engine::AI_DIR)
            .join("bundles")
            .join(name)
    };
    let mut scan = Scan {
        installer: None,
        would_admit: Vec::new(),
        not_admitted: Vec::new(),
        current: Vec::new(),
    };
    let installer = match installer_if_granted(app_root, node, holder_key, true)? {
        InstallerGrant::Held(installer) => installer,
        InstallerGrant::Unavailable { why, reason } => {
            let genesis = first_holder_key(app_root).ok().as_deref() == Some(holder_key);
            let others = other_installers(app_root, node, holder_key);
            for name in bundles {
                let root = bundle_root(name);
                if !command_items(&root)?.is_empty()
                    && !record_is_current(app_root, name, &root, node_key)?
                {
                    // Another identity counts only if its grant holds what
                    // this bundle's commands need.
                    let other = others
                        .iter()
                        .find(|(_, other)| judge_installer(policy, other, &root).is_ok())
                        .map(|(key, _)| key.as_str());
                    let repair = unavailable_repair(why, genesis, other);
                    scan.not_admitted.push(BundleNotAdmitted {
                        bundle: name.clone(),
                        code: INSTALLER_GRANT_UNAVAILABLE.to_owned(),
                        reason: reason.clone(),
                        repair,
                    });
                }
            }
            return Ok(scan);
        }
    };
    for name in bundles {
        match admission_status(
            policy,
            &installer,
            app_root,
            name,
            &bundle_root(name),
            node_key,
        )? {
            AdmissionStatus::NoCommands => {}
            AdmissionStatus::Current => scan.current.push(name.clone()),
            AdmissionStatus::WouldAdmit => scan.would_admit.push(name.clone()),
            AdmissionStatus::CapabilityMissing(reason) => scan
                .not_admitted
                .push(BundleNotAdmitted::capability_missing(name.clone(), reason)),
        }
    }
    scan.installer = Some(installer);
    Ok(scan)
}
