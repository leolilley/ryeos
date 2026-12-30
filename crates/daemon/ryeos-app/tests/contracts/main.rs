//! ryeos-app integration tests: shipped-profile and release contracts.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod bundle_release_feature_admission;
mod external_content_profile_limits;
mod node_profiles_member;
mod run_context_narrowing;
