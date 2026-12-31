//! ryeos-state integration tests: source scans of the workspace.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod principal_owner_guard;
mod product_names_guard;
mod project_head_key_guard;
mod project_snapshot_history_callers_guard;
#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;
mod thread_created_sites_guard;
