//! ryeosd source guards: scans of the shipped bundles and the workspace's
//! source. They set no process-global state, so they share one binary; the
//! merge-gate classifier and the pre-review checks find a guard by this
//! folder's name. Built with the features a shipped daemon carries, as every
//! daemon test binary is.

mod compiled_service_handlers_guard;
mod install_boundary_guard;
