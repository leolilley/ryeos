//! client-base integration tests: contract pins over fixtures, snapshots and shipped wording.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod adapter_parity;
mod column_priority_pin;
mod field_contract_fixtures;
mod seat_project_wording_bound;
mod view_binding_cutover;
