//! The administrator step that puts a host service's user namespace profile in
//! place, or takes it out, outside the daemon image.
//!
//! `ryeos node host setup` and `ryeos node host retire` run the installed
//! daemon as the administrator, and once its profile is loaded that run is
//! confined by it and cannot manage profiles. After the daemon's run, each
//! command runs this binary as the administrator once more with one fixed
//! argument list, so the profile is loaded and removed by an unconfined
//! process through the same Lillux installer.

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{Context, Result};

/// The first argument of the administrator step. Anyone can type it; it runs
/// the same Lillux installer and checks host setup runs, and does nothing a
/// non-administrator could not already do (the administrator requirement is
/// checked before any profile is touched).
pub const ADMIN_ARGUMENT: &str = "host-profile-admin";

const INSTALL: &str = "install";
const SETTLE: &str = "settle";

/// Run the administrator step when `args` (the process arguments after the
/// program name) ask for it, returning its outcome.
pub fn run_if_requested(args: &[String]) -> Option<anyhow::Result<()>> {
    if args.first().map(String::as_str) != Some(ADMIN_ARGUMENT) {
        return None;
    }
    Some(run(&args[1..]))
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [action, flag, root] if action == INSTALL && flag == "--app-root" => {
            ryeos_node::host_profile::install_for_app_root(&PathBuf::from(root))
        }
        [action] if action == SETTLE => ryeos_node::host_profile::settle_after_retirement(),
        _ => anyhow::bail!("{ADMIN_ARGUMENT}: unknown arguments"),
    }
}

/// After host setup's administrator run: load the profile for each service
/// image the node's association holds.
pub fn install_profiles(app_root: &std::path::Path) -> Result<()> {
    install_profiles_through(app_root, step)
}

fn install_profiles_through(
    app_root: &std::path::Path,
    run: impl FnOnce(Vec<OsString>) -> Result<()>,
) -> Result<()> {
    run(vec![
        INSTALL.into(),
        "--app-root".into(),
        app_root.as_os_str().to_owned(),
    ])
    .with_context(|| {
        "the host service is set up but its user namespace profile could not be loaded, so on a \
         host that restricts user namespaces the node will not start; run `ryeos node host setup` \
         again as the administrator to load it"
    })
}

/// After host retire's administrator run: take the profile line of each
/// retired service out of the daemon profiles.
pub fn settle_profiles() -> Result<()> {
    settle_profiles_through(step)
}

fn settle_profiles_through(run: impl FnOnce(Vec<OsString>) -> Result<()>) -> Result<()> {
    run(vec![SETTLE.into()]).with_context(|| {
        "the host service is retired but its user namespace profile was not removed; run `ryeos \
         node host retire --confirm` again as the administrator to remove it"
    })
}

fn step(arguments: Vec<OsString>) -> Result<()> {
    let cli = std::env::current_exe().context("locate the installed ryeos CLI")?;
    let mut all = vec![OsString::from(ADMIN_ARGUMENT)];
    all.extend(arguments);
    lillux::run_as_administrator(&cli, &all)
        .with_context(|| format!("run the profile step through {}", cli.display()))
}

#[cfg(test)]
#[path = "host_profile_admin_tests.rs"]
mod tests;
