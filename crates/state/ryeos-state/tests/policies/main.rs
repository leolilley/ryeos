//! ryeos-state integration tests: shipped policies, capture and golden vectors.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod bundled_qualification_policies;
mod development_capture_policy;
mod golden;
mod local_worker_capture;
