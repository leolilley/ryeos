//! ryeos-client-runtime integration tests: the seat: bootstrap, control, handoff, observation and reproof.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

#[path = "../common/mod.rs"]
mod common;
mod seat_bootstrap;
mod seat_control;
mod seat_handoff;
mod seat_observe;
mod seat_reproof;
#[path = "../seat_support/mod.rs"]
mod seat_support;
