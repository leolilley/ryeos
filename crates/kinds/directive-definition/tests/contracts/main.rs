//! ryeos-directive-definition integration tests: provider records and shipped
//! directive hooks.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod mock_model_provider_record;
mod ple_gateway_entry;
mod shipped_directive_hooks;
mod shipped_provider_records;
