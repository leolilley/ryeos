//! The AppArmor profile that lets the node daemon image create user
//! namespaces on a host that restricts them
//! (`kernel.apparmor_restrict_unprivileged_userns=1`).
//!
//! The text holds two profiles. The first is attached by path to the one
//! pinned daemon image and allows everything the daemon did unconfined, naming
//! each rule class, plus the `userns` rule. What the daemon image executes
//! inherits that profile (`ix`), which is how the launcher reaches the daemon
//! itself: the kernel refuses any other change of profile at an exec made
//! under `no_new_privs`. The second, `<name>-sandboxed`, names the same
//! classes without `userns`. A sandboxed launch's child asks for it as a
//! stack just before it execs the workload (see `workload_profile`); the
//! result is the intersection of the two, which only narrows, so the kernel
//! allows it under `no_new_privs`, and the grant stops at the sandbox.
//! `attach_disconnected` lets an exec from a memfd or an unlinked file reach
//! the rules, where its path is just `/`, and the daemon reads that root
//! directory too (`/ r`). The profile is named from a digest of that path, a
//! name and nothing more: AppArmor attaches by path, so the digest pins no
//! content.

use std::collections::BTreeSet;
use std::path::Path;

use crate::Sha256Digest;

/// Characters that would widen the attachment, end the path early or change
/// how AppArmor reads it. A path holding any of them is refused rather than
/// escaped.
const REFUSED_CHARACTERS: &str = "*?[]{}^\"`\\,;#@";

/// Why a daemon path cannot be written into a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernsProfileRefusal {
    /// The path is not valid UTF-8.
    NotText,
    /// The path is not absolute.
    NotAbsolute,
    /// The path has a `.` or `..` segment, an empty segment or a trailing
    /// `/`: AppArmor matches the resolved path, so such a profile would load
    /// and never attach.
    NotCanonical,
    /// The path holds a glob or special character, white space or a control
    /// or non-ASCII character.
    SpecialCharacter(char),
}

impl std::fmt::Display for UsernsProfileRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotText => write!(f, "the daemon path is not valid UTF-8"),
            Self::NotAbsolute => write!(f, "the daemon path is not absolute"),
            Self::NotCanonical => write!(
                f,
                "the daemon path is not in canonical form (a `.` or `..` segment, `//` or a trailing `/`)"
            ),
            Self::SpecialCharacter(character) => write!(
                f,
                "the daemon path holds {character:?}, which AppArmor reads as more than a file name"
            ),
        }
    }
}

impl std::error::Error for UsernsProfileRefusal {}

/// The profile for one daemon image path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernsProfile {
    name: String,
    path: String,
    text: String,
}

impl UsernsProfile {
    /// The profile that grants user namespace creation to `daemon` alone.
    pub fn for_daemon(daemon: &Path) -> Result<Self, UsernsProfileRefusal> {
        let path = daemon.to_str().ok_or(UsernsProfileRefusal::NotText)?;
        if !path.starts_with('/') {
            return Err(UsernsProfileRefusal::NotAbsolute);
        }
        if path[1..].split('/').any(|s| matches!(s, "" | "." | "..")) {
            return Err(UsernsProfileRefusal::NotCanonical);
        }
        if let Some(refused) = path
            .chars()
            .find(|c| !c.is_ascii_graphic() || REFUSED_CHARACTERS.contains(*c))
        {
            return Err(UsernsProfileRefusal::SpecialCharacter(refused));
        }
        let path_digest = Sha256Digest::of(path.as_bytes()).to_bare_hex();
        let name = format!("ryeos-userns-{}", &path_digest[..16]);
        let text = render(&name, path, &BTreeSet::new());
        Ok(Self {
            name,
            path: path.to_owned(),
            text,
        })
    }

    /// The path the profile attaches to.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The text with one record line for each host service that relies on the
    /// profile, sorted and unique. With no service it is [`Self::text`].
    pub fn render_for(&self, services: &BTreeSet<String>) -> String {
        render(&self.name, &self.path, services)
    }

    /// The profile's name, which is also its file name under
    /// `/etc/apparmor.d`. It is a digest of the path, not of the file.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The exact profile text.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// The prefix of the record line a host service adds to the profile it relies
/// on.
pub(super) const SERVICE_LINE_PREFIX: &str = "# ryeos-host-service: ";

/// The profile's flags: enforce mode, with disconnected paths (a memfd or a
/// deleted file the image executes) attached like any other.
pub(super) const PROFILE_FLAGS: &str = "flags=(attach_disconnected)";

/// The rule classes both profiles name, so a denial can only come from a class
/// this list leaves out.
const BASE_RULES: &str = "  capability,\n  network,\n  /** rwlkm,\n  mount,\n  remount,\n  umount,\n  pivot_root,\n  ptrace,\n  signal,\n  unix,\n  dbus,\n  mqueue,\n  io_uring,\n";

/// The suffix of the profile a sandboxed workload is stacked with.
pub const SANDBOXED_SUFFIX: &str = "-sandboxed";

/// The name of the profile the sandboxed workloads of the daemon profile
/// `daemon_profile` are stacked with.
pub fn sandboxed_profile_name(daemon_profile: &str) -> String {
    format!("{daemon_profile}{SANDBOXED_SUFFIX}")
}

fn render(name: &str, path: &str, services: &BTreeSet<String>) -> String {
    let mut text = String::from("abi <abi/4.0>,\n");
    for service in services {
        text.push_str(SERVICE_LINE_PREFIX);
        text.push_str(service);
        text.push('\n');
    }
    let sandboxed = sandboxed_profile_name(name);
    text.push_str(&format!(
        "include <tunables/global>\n\n\
         profile {sandboxed} {PROFILE_FLAGS} {{\n{BASE_RULES}  /** ix,\n  / r,\n  / ix,\n}}\n\n\
         profile {name} {path} {PROFILE_FLAGS} {{\n{BASE_RULES}  userns,\n  /** ix,\n  / r,\n  / ix,\n  change_profile -> &{sandboxed},\n}}\n"
    ));
    text
}

/// What the host's user namespace policy leaves the daemon able to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernsVerdict {
    /// The probe created a user namespace: AppArmor does not stand in the way,
    /// or is not there.
    Permitted,
    /// The restriction is on, the probe failed, and the daemon's profile is
    /// not loaded.
    RestrictedNoProfile,
    /// The restriction is on, the probe failed, and the daemon's profile is
    /// loaded: it does not apply to this process.
    RestrictedProfileDoesNotApply,
    /// The probe failed with the restriction off: another cause, kept as the
    /// probe's own refusal.
    ProbeFailed(crate::userns_probe::UsernsRefusal),
}

/// The verdict for one probe result, given whether the daemon's profile is
/// loaded on this host.
pub fn userns_verdict(
    probe: Result<(), crate::userns_probe::UsernsRefusal>,
    profile_loaded: bool,
) -> UsernsVerdict {
    match probe {
        Ok(()) => UsernsVerdict::Permitted,
        Err(refusal) if refusal.apparmor_restricted && profile_loaded => {
            UsernsVerdict::RestrictedProfileDoesNotApply
        }
        Err(refusal) if refusal.apparmor_restricted => UsernsVerdict::RestrictedNoProfile,
        Err(refusal) => UsernsVerdict::ProbeFailed(refusal),
    }
}

mod install;

pub use install::{
    POLICY_DIRECTORY, ProfileLoader, ProfilePolicyRefusal, install_userns_profile, mediates_userns,
    remove_unassociated_userns_profiles, remove_userns_profile, root_profile_loader,
    with_userns_profile,
};

#[cfg(test)]
mod install_tests;
#[cfg(test)]
mod tests;
