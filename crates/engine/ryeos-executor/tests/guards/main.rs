//! ryeos-executor integration tests: source guards over the executor, the
//! application crate and the daemon binary.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They only read source files and set no
//! process-global state, so they share a process; a test that does stays its
//! own binary with its reason in `Cargo.toml`.

mod callback_socket_sites;
mod caller_error_text_guard;
mod inline_kinds_declare_no_caps_guard;
mod launch_gate_guard;
mod own_bundle_engine_guard;
mod pinned_snapshot_sites;
mod recording_depth_gate_guard;
mod run_live_authority_guard;
