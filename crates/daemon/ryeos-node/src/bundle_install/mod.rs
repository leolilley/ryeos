//! Installing and replacing one bundle on a node: the copy, the journal that
//! undoes it, the guards, the plan the node would boot with, and the lane rules
//! for a publication that replaces an installed one.

pub mod atomic;
#[cfg(test)]
mod guard_tests;
pub mod guards;
pub mod install;
#[cfg(test)]
mod install_tests;
pub mod lane_update;
pub mod own_install;
#[cfg(test)]
mod own_install_tests;
pub mod own_space;
#[cfg(test)]
mod own_space_tests;
pub mod plan;
pub mod replace;
pub mod request;
#[cfg(test)]
mod role_change_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use install::{install, install_with_checks, installer_refusal};
pub use request::{
    AdmissionMode, BundleAlreadyInstalledError, InstallAdmission, InstallAuthority, InstallChecks,
    LaneInstall, LaneUpdate, Request, validate_name,
};
