//! ryeos-engine integration tests: source and shipped-profile scans.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod authored_qualification_profiles;
mod boot_builder_directories;
mod control_directory_guard;
mod node_name_readers;
