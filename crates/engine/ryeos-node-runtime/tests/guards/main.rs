//! ryeos-node-runtime integration tests: source guards over the authority act
//! writers, the authority log's writers and the shipped service disclosures,
//! and the shipped init profiles' optional sections against the policy table.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They only read source and bundle files
//! and set no process-global state, so they share a process; a test that does
//! stays its own binary with its reason in `Cargo.toml`.

mod authority_act_writers_guard;
mod authority_log_writers_guard;
mod shipped_disclosure_guard;
mod shipped_profile_optional_sections;
