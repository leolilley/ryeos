//! core-tools integration tests: bundle building, signing and the operator-key source guard.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod build_bundle_smoke;
mod bundle_resign_new_key;
mod bundle_sign_selected_key;
mod operator_key_sites_guard;
