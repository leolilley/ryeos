//! Native host-service integration behind one platform-neutral lifecycle
//! contract.
//!
//! A client supplies an exact administrator-approved launch specification and
//! receives an opaque, protected state directory. The native adapter owns
//! service-manager files, activation, and narrow control-channel delegation;
//! the client owns durable lifecycle semantics in that state directory.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::{ControllerAccount, PinnedDirectory};

pub mod apparmor;
mod installation;
mod resources;
mod runit;
mod systemd;

pub use systemd::{
    HostServiceManager, HostServiceManagerRefusal, HostServiceProbe, probe_host_service_manager,
};

pub use resources::{
    MAXIMUM_CONTROLLER_OOM_SCORE_ADJ, MINIMUM_CONTROLLER_OOM_SCORE_ADJ, NodeHostResources,
    NodeHostResourcesRefusal,
};
pub use runit::HostServiceLogDirectoryRefused;

/// Exact host-selected process image for one supervised service. This is an
/// administrator-only host-maintenance input, never node policy or a worker
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostServiceLaunch {
    pub schema_version: u32,
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub account: ControllerAccount,
}

/// Host-selected limits and restart rules for one supervised service, beside
/// its launch. The values are the client's; Lillux renders them into the
/// native service definition without interpreting them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostServicePolicy {
    /// The ceilings of the whole service, enforced where the selected account
    /// cannot raise them.
    pub resources: crate::ProcessScopeResourceLimits,
    /// Exit statuses after which the service manager must not restart the
    /// service, sorted and unique. Any other failure is restarted.
    pub restart_prevent_exit_statuses: Vec<u8>,
}

impl HostServicePolicy {
    pub fn validate(&self) -> Result<()> {
        self.resources.validate().map_err(anyhow::Error::msg)?;
        if self.restart_prevent_exit_statuses.contains(&0)
            || !self
                .restart_prevent_exit_statuses
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        {
            anyhow::bail!("restart-prevent exit statuses must be nonzero, sorted and unique");
        }
        Ok(())
    }
}

/// Native supervision operations expressed without manager-specific terms.
pub trait HostServiceController: Send + Sync {
    fn check_available(&self) -> Result<()>;
    fn request_up(&self) -> Result<()>;
    fn request_down(&self) -> Result<()>;
    /// Want the service down without signalling a running process: the
    /// supervisor does not restart it after its next exit. For a supervised
    /// process that is already exiting on its own and must not be restarted.
    fn inhibit_restart(&self) -> Result<()>;
    /// Want the service down and have the supervisor end its exact process
    /// with the definitive signal. The supervisor owns that process identity,
    /// so no pid read from elsewhere is promoted into signal authority. Only
    /// for a process a graceful request could not end.
    fn force_down(&self) -> Result<()>;
    /// Want the service down and return only once the supervisor reports its
    /// process gone, or refuse when `timeout` passes first. A down request
    /// alone returns while the process may still be exiting.
    fn wait_down(&self, timeout: std::time::Duration) -> Result<()>;
    /// Opaque native boot disposition retained by a client's upgrade journal.
    fn capture_upgrade_state(&self) -> Result<serde_json::Value>;
    fn restore_upgrade_state(&self, state: &serde_json::Value) -> Result<()>;
}

/// One exact native service association. `state_directory` remains root-owned;
/// the native adapter may grant the selected controller read/traversal access
/// to public association testimony and a narrowly delegated private child.
pub struct HostServiceInstallation {
    pub state_directory: PinnedDirectory,
    /// Exact native launch contract recovered from the administrator-owned
    /// service definition. Clients must compare this with their own state
    /// before trusting the returned directory.
    pub launch: HostServiceLaunch,
    pub controller: Box<dyn HostServiceController>,
}

/// Discover one existing native service. An occupied but malformed native
/// association is an error, never permission to spawn directly.
pub fn discover_host_service(name: &str) -> Result<Option<HostServiceInstallation>> {
    let runit = runit::discover(name)?;
    let systemd = systemd::discover(name)?;
    match (runit, systemd) {
        (Some(_), Some(_)) => anyhow::bail!(
            "host_service_association_conflict: `{name}` is associated with both runit and systemd; refusing to choose"
        ),
        (Some(installation), None) | (None, Some(installation)) => Ok(Some(installation)),
        (None, None) => Ok(None),
    }
}

/// The service manager this host would provision through, or why none.
pub fn host_service_manager() -> std::result::Result<HostServiceProbe, HostServiceManagerRefusal> {
    probe_host_service_manager(std::path::Path::new("/"))
}

/// Publish one administrator-approved native service realization through the
/// service manager the host runs. It remains down until its client requests
/// its ordinary lifecycle transition. `policy` is rendered into a manager
/// that enforces it in the service definition (systemd); runit's realization
/// carries no limits of its own and restarts after any exit until its
/// controller inhibits the restart.
pub fn provision_host_service(
    manager: HostServiceManager,
    name: &str,
    launch: &HostServiceLaunch,
    policy: &HostServicePolicy,
) -> Result<()> {
    policy.validate()?;
    // The caller chose `manager` once for the association (and its publisher);
    // an association already recorded under the other manager is refused, never
    // moved, and nothing here probes again.
    if let Some(recorded) = recorded_manager(name)?
        && recorded != manager
    {
        anyhow::bail!(
            "host_service_association_conflict: `{name}` is recorded under {} and is being provisioned under {}; refusing to move it",
            recorded.as_str(),
            manager.as_str()
        );
    }
    match manager {
        HostServiceManager::Runit => runit::provision(name, launch),
        HostServiceManager::Systemd => systemd::provision(name, launch, policy),
    }
}

/// Put the user namespace profile for one provisioned service's image in
/// place, loaded. The host loads and removes profiles from an unconfined
/// administrator process, never from the daemon image's own administrator
/// run, which its profile confines once one is loaded. Does nothing where
/// the kernel's AppArmor does not restrict user namespaces.
pub fn install_host_service_profile(name: &str, daemon: &std::path::Path) -> Result<()> {
    if !apparmor::mediates_userns() {
        return Ok(());
    }
    apparmor::install_userns_profile(
        std::path::Path::new(apparmor::POLICY_DIRECTORY),
        &apparmor::root_profile_loader(),
        name,
        daemon,
    )
}

/// Take the profile line of every service that is no longer associated with
/// the host out of the daemon profiles, removing a profile with its last
/// line. `associated` names the services the host still has. Runs from an
/// unconfined administrator process, after the services have been retired.
pub fn settle_host_service_profiles(associated: &std::collections::BTreeSet<String>) -> Result<()> {
    apparmor::remove_unassociated_userns_profiles(
        std::path::Path::new(apparmor::POLICY_DIRECTORY),
        &apparmor::root_profile_loader(),
        associated,
    )
}

/// The service manager one named association goes through. The records decide
/// first: an association recorded under one manager stays with it, whatever
/// the host probes as now; records under both are refused, never chosen
/// between; with records under neither, the probe chooses and its refusal is
/// returned as is. Provision, retire and the delegation choice all ask here,
/// so a host whose supervisor changed after setup cannot split one
/// association across two managers.
pub fn host_service_manager_for(name: &str) -> Result<HostServiceManager> {
    match recorded_manager(name)? {
        Some(recorded) => Ok(recorded),
        None => select_manager(name, false, false, || {
            Ok(host_service_manager().map_err(anyhow::Error::new)?.manager)
        }),
    }
}

/// The manager an association is already recorded under, if any; records under
/// both are a typed conflict.
fn recorded_manager(name: &str) -> Result<Option<HostServiceManager>> {
    let runit_recorded = runit::discover(name)?.is_some();
    let systemd_recorded = systemd::has_records(name)?;
    match (runit_recorded, systemd_recorded) {
        (false, false) => Ok(None),
        _ => select_manager(name, runit_recorded, systemd_recorded, || {
            unreachable!("a recorded association is never probed")
        })
        .map(Some),
    }
}

fn select_manager(
    name: &str,
    runit_recorded: bool,
    systemd_recorded: bool,
    probe: impl FnOnce() -> Result<HostServiceManager>,
) -> Result<HostServiceManager> {
    match (runit_recorded, systemd_recorded) {
        (true, true) => anyhow::bail!(
            "host_service_association_conflict: `{name}` is associated with both runit and systemd; refusing to choose"
        ),
        (true, false) => Ok(HostServiceManager::Runit),
        (false, true) => Ok(HostServiceManager::Systemd),
        (false, false) => probe(),
    }
}

/// How the host's log root came to be recorded: created by Lillux, or found
/// already present and admitted after the exact owner and mode check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogRootAdmission {
    Created,
    Found,
}

/// What the host recorded about its log root, for setup's receipt; `None`
/// when nothing is recorded or this host has no native service directory.
pub fn host_log_root_admission() -> Result<Option<LogRootAdmission>> {
    runit::log_root_admission()
}

/// One native service association found by enumeration. Enumeration reads
/// only the recorded launch; it never validates that the launch can still run,
/// so an association whose client is gone is still named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostServiceAssociation {
    pub name: String,
    /// The recorded launch, or why it could not be read. An association
    /// without a readable launch record is never retired by name.
    pub launch: std::result::Result<HostServiceLaunch, String>,
    /// Whether the service manager is currently set to supervise it.
    pub activated: bool,
    /// Whether the service's log directory exists with exactly the owner and
    /// mode provisioning sets, or what is wrong with it. Doctor reports it.
    pub log_directory: std::result::Result<(), String>,
}

/// Enumerate native service associations whose name starts with `prefix`.
/// `None` means this host has no readable native service directory: the
/// service manager is absent, or its directory is not readable by the caller.
pub fn list_host_services(prefix: &str) -> Result<Option<Vec<HostServiceAssociation>>> {
    match (runit::list(prefix)?, systemd::list(prefix)?) {
        (None, None) => Ok(None),
        (runit, systemd) => Ok(Some(runit.into_iter().chain(systemd).flatten().collect())),
    }
}

/// Retire one native service association: bring it down, deactivate it, wait
/// (bounded) for the service manager to release it, then remove its service
/// definition and its logs. `expected` must equal the launch the association
/// records, so a caller retires exactly what it inspected. `Ok(false)` means
/// no association existed; leftovers of an interrupted retirement are removed.
pub fn retire_host_service(name: &str, expected: &HostServiceLaunch) -> Result<bool> {
    // The recorded manager retires it. With no records of either, a host that
    // probes as systemd goes to systemd's retire (leftovers of an interrupted
    // setup) and every other host to runit's. That includes a host whose
    // probe refuses: with no records of either manager and none to find,
    // runit's retire only reports `Ok(false)`, "nothing was retired", which
    // is true there and removes nothing.
    let manager = select_manager(
        name,
        runit::discover(name)?.is_some(),
        systemd::has_records(name)?,
        || {
            Ok(match host_service_manager().map(|probe| probe.manager) {
                Ok(HostServiceManager::Systemd) => HostServiceManager::Systemd,
                _ => HostServiceManager::Runit,
            })
        },
    )?;
    let retired = match manager {
        HostServiceManager::Systemd => systemd::retire(name, expected)?,
        HostServiceManager::Runit => runit::retire(name, expected)?,
    };
    Ok(retired)
}

pub use installation::{
    exec_install_transaction, run_as_administrator, validate_install_transaction,
};

#[cfg(test)]
mod manager_selection_tests {
    use super::*;

    fn probe_systemd() -> Result<HostServiceManager> {
        Ok(HostServiceManager::Systemd)
    }

    fn probe_must_not_run() -> Result<HostServiceManager> {
        panic!("recorded associations are never re-probed")
    }

    #[test]
    fn recorded_runit_association_stays_with_runit_on_a_host_that_now_probes_as_systemd() {
        let chosen = select_manager("ryeos-a", true, false, probe_must_not_run).unwrap();
        assert_eq!(chosen, HostServiceManager::Runit);
    }

    #[test]
    fn recorded_systemd_association_stays_with_systemd() {
        let chosen = select_manager("ryeos-a", false, true, probe_must_not_run).unwrap();
        assert_eq!(chosen, HostServiceManager::Systemd);
    }

    #[test]
    fn records_under_both_managers_are_refused_not_chosen_between() {
        let error = select_manager("ryeos-a", true, true, probe_must_not_run).unwrap_err();
        assert!(format!("{error:#}").starts_with("host_service_association_conflict"));
    }

    #[test]
    fn an_association_with_no_records_goes_to_the_probe() {
        let chosen = select_manager("ryeos-a", false, false, probe_systemd).unwrap();
        assert_eq!(chosen, HostServiceManager::Systemd);
    }
}
