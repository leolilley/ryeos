//! ryeos-app integration tests: source scans of the workspace.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

mod app_state_tasks_guard;
mod daemon_root_from_environment_guard;
mod host_id_map_tool_record_guard;
mod kind_level_act_reads_guard;
mod launch_backend_kind_guard;
mod narrowed_context_guard;
mod node_secret_readers_guard;
mod queued_act_delivery_guard;
mod recording_depth_writer_guard;
mod registered_project_outcome_guard;
mod root_fresh_act_guard;
mod run_owner_sites_guard;
#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;
mod seat_reader_guard;
mod serde_depth_guard;
mod service_gate_test_support_guard;
mod thread_act_path_names_no_tool_guard;
