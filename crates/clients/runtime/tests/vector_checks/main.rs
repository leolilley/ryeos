//! ryeos-client-runtime integration tests: the shared vectors run through the codec, history, seat and tail layers.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod admission_vectors;
mod codec_vectors;
#[path = "../common/mod.rs"]
mod common;
mod deferred_vectors;
mod history_vectors;
mod retention_vectors;
mod seat_digest_vectors;
mod seat_vectors;
mod tail_vectors;
