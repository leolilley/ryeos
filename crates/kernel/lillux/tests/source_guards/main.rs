//! lillux integration tests: source scans of the repository.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod crypto_library_types_guard;
mod daemon_image_profile_guard;
mod dumpable_writes_guard;
mod hash_sites_guard;
mod key_role_writers_guard;
mod no_follow_open_callers_guard;
mod no_hardcoded_root_pid_namespace;
#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;
mod signed_at_readers_guard;
mod signing_domains_guard;
mod strict_signature_sweep;
mod strict_verify_allowance_guard;
