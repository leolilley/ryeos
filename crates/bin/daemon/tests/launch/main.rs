//! ryeosd integration tests: launch trust, native runtime, cancellation and capability checks.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

#![recursion_limit = "256"]

mod caller_error_seam_e2e;
mod caller_error_text_e2e;
mod cancel_five_facts_e2e;
mod cancel_follow_e2e;
mod cancel_running_tool_e2e;
mod capability_provider_e2e;
mod codex_session_e2e;
mod disabled_isolation_profiles_e2e;
mod durable_effect_unproven_ceiling_e2e;
mod endorsement_launch_e2e;
mod host_access_e2e;
mod inline_in_process_child_lineage_e2e;
mod interpreter_rule_e2e;
mod launch_refusal_e2e;
mod launch_trust_directive_e2e;
mod launch_trust_floor_e2e;
mod launch_trust_hook_e2e;
mod live_project_sourced_runtime_e2e;
mod mcp_key_grant_e2e;
mod native_async_cancellation_e2e;
mod native_resume_after_restart_e2e;
mod not_executed_spawn_e2e;
mod overlay_seal_unrepresentable_e2e;
mod required_caps_e2e;
mod vault_name_ceiling_e2e;
mod vault_provider_narrow_e2e;
mod worker_session_on_pushed_head_e2e;
