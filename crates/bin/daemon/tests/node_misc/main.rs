//! ryeosd integration tests: node lifecycle, state, records and the remaining daemon checks.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

mod auth_audience_e2e;
mod authoring_key_e2e;
mod callback_probe_e2e;
mod central_auth_login_e2e;
mod cleanup_e2e;
mod cleanup_invariants;
mod client_contract_e2e;
mod client_contract_launch_e2e;
mod client_contract_python_e2e;
mod client_contract_typescript_e2e;
mod config_schema_validation_e2e;
mod dispatch_pin;
mod event_storage_policy_e2e;
mod external_status_e2e;
mod f4_reporter_revisions;
mod fast_fixture_smoke;
mod first_holder_rename_top_up_e2e;
mod first_holder_top_up_e2e;
mod fleet_operator_key_e2e;
mod idle_outbound_e2e;
mod init_card_pty_e2e;
mod init_plan_prompt_pty_e2e;
mod init_rerun_e2e;
mod init_superseded_root_e2e;
mod install_one_path_e2e;
mod install_role_change_e2e;
mod install_schedules_e2e;
mod item_revisions_e2e;
mod large_object_quarantine_e2e;
mod live_bundle_change_refused_e2e;
mod live_session_gc_e2e;
mod live_session_route_act_e2e;
mod node_journal_e2e;
mod node_start_failure_e2e;
mod node_status_exit_e2e;
mod operator_rotation_start_e2e;
mod outcome_events_e2e;
mod pinned_advance_head_e2e;
mod records_read_e2e;
mod renamed_node_e2e;
mod respawn_taken_port_e2e;
mod restart_replay_e2e;
mod scheduler_e2e;
mod scheduler_owner_identity_e2e;
mod set_aside_commands_e2e;
mod state_span_tree;
mod state_store_integration;
mod stop_cause_e2e;
mod thread_projection_authority;
mod thread_tail_descriptor_e2e;
mod threads_tree_read_e2e;
