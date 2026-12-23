//! ryeosd integration tests: directive run control: restart and resume, deadlines, the runtime, plans, hooks, delegation and finish checks.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

#[path = "../common/fanout_budget.rs"]
mod fanout_budget;
#[path = "../common/stub_rig.rs"]
mod stub_rig;

mod delegate_e2e;
mod directive_observing_hooks_e2e;
mod directive_pushed_head_e2e;
mod directive_runtime_e2e;
mod finish_check_e2e;
mod issued_attempt_kill_e2e;
mod local_worker_route_e2e;
mod plan_tool_e2e;
mod published_directive_caller_e2e;
mod restart_resume_retry_e2e;
mod return_nudge_e2e;
mod run_deadline_e2e;
mod snapshot_outlasts_run_e2e;
mod tool_arguments_schema_e2e;
