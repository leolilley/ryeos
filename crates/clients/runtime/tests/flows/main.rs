//! ryeos-client-runtime integration tests: runtime flows on the deterministic platform, transfer bounds and the store-writer and browser-sink source guards.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod append_flows;
mod browser_sink_guard;
#[path = "../common/mod.rs"]
mod common;
mod recovery_flows;
mod runtime_flows;
mod store_writers_guard;
mod streams_timing;
mod touch_close_flows;
mod transfer_bounds;
mod transfer_flows;
