//! ryeos-cli integration tests: the built command line run as a child.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod grant_label_help;
mod help_reads_no_app_root;
mod json_error_codes;
mod lifecycle_items;
mod package_commands;
mod package_not_found;
mod package_resolved_items;
