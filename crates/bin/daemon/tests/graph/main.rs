//! ryeosd integration tests: graph execution and the goal judge.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

#[path = "../common/stub_rig.rs"]
mod stub_rig;

mod ask_node_e2e;
mod execute_cap_one_code_e2e;
mod follow_child_caps_e2e;
mod follow_cohort_refusal_e2e;
mod goal_judge_e2e;
mod graph_action_completes_with_permitted_cap_e2e;
mod graph_fail_node_e2e;
mod graph_follow_e2e;
mod graph_native_resume_after_restart_e2e;
mod graph_replay_report_e2e;
mod graph_segment_continuation_e2e;
mod graph_spawn_smoke;
mod model_routing_e2e;
mod run_narrowing_e2e;
mod staged_cache_prefix_e2e;
mod staged_gates_e2e;
mod thread_title_e2e;
mod walkthrough_e2e;
