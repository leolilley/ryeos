//! ryeos-ui integration tests: source guards over the UI crate, its
//! bindings and the shipped items.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They only read source and item files
//! and set no process-global state, so they share a process; a test that does
//! stays its own binary with its reason in `Cargo.toml`. A guard that skips its
//! own file names it under `tests/guards/`, and the source walks skip the
//! whole `tests` directory.

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

mod binding_principal_readers_guard;
mod item_titles_retired_guard;
mod live_path_sites_guard;
mod project_identity_sites_guard;
mod shipped_bindings_no_free_path;
mod signature_wording_guard;
