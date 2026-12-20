//! ryeos-client-rune integration tests: the shell over the in-memory fixture
//! and its layout checks.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod headless;
mod layout_literals;
mod layout_rects;
