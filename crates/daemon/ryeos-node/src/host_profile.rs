//! The user namespace profile step of `ryeos node host setup` and `ryeos node
//! host retire`.
//!
//! The installed daemon image runs the administrator side of both commands,
//! and once its profile is loaded the profile confines that run, so it cannot
//! load or remove a profile. The unconfined CLI therefore runs this step as
//! the administrator after the image's run: setup puts the profile for each
//! provisioned service's image in place, retire takes out the lines of the
//! services the host no longer has. The daemon image never calls it.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};

use crate::supervision::{host_services, publisher_service_name, service_name};

/// Put the profile for the image of each service associated with `app_root`
/// (its node service and its bundle publisher service) in place, loaded.
pub fn install_for_app_root(app_root: &Path) -> Result<()> {
    lillux::require_administrator()?;
    let name = service_name(app_root)?;
    let publisher = publisher_service_name(&name);
    let services = host_services()?
        .context("this host has no readable native service directory; no profile to install")?;
    for wanted in [&name, &publisher] {
        let Some(service) = services.iter().find(|service| &service.name == wanted) else {
            continue;
        };
        let launch = service.retirable_launch()?;
        lillux::install_host_service_profile(wanted, &launch.executable).with_context(|| {
            format!(
                "install the user namespace profile of host service {wanted} for {}",
                launch.executable.display()
            )
        })?;
    }
    Ok(())
}

/// Take the profile lines of every service the host no longer has out of the
/// daemon profiles.
pub fn settle_after_retirement() -> Result<()> {
    lillux::require_administrator()?;
    let associated: BTreeSet<String> = host_services()?
        .unwrap_or_default()
        .into_iter()
        .map(|service| service.name)
        .collect();
    lillux::settle_host_service_profiles(&associated)
        .context("remove the user namespace profile of a retired host service")
}
