//! lillux integration tests: the ELF linkage reader and the loader search,
//! both judged against synthetic ELF files built by one shared builder.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They build files in memory or in their
//! own temporary directories and set no process-global state, so they share a
//! process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

#[path = "../support/elf_builder.rs"]
mod elf_builder;

mod elf_linkage;
mod library_search;
