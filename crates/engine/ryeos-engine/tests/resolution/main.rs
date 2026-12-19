//! ryeos-engine integration tests: item and executor resolution.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod executor_resolution;
mod path_poisoning;
mod resolution_pipeline;
mod runtime_registry;
