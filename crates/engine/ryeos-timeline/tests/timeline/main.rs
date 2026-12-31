//! ryeos-timeline integration tests: the fold, its fixtures and goldens, and the presentation contracts.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod contract_document;
mod decline_reason;
mod event_coverage;
mod fold;
mod hosted_command;
mod input_dropped;
mod presentation;
mod statuses;
