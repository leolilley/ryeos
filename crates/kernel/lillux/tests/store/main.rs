//! lillux integration tests: the content store and file primitives.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod atomic_fs;
mod cas_materialize_executable;
mod cas_store;
mod entry_limit_counts_directories;
mod item_framed_content_refusal;
mod key_byte_equality;
mod secure_stream;
