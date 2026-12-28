//! ryeosd integration tests: server-sent event streams and the UI session.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

// The shared helpers below reach the daemon harness as crate::common.
use ryeosd::test_support as common;
#[allow(
    dead_code,
    reason = "shared by test binaries; not every binary uses every helper"
)]
#[path = "../common/project_apply.rs"]
mod project_apply;
#[path = "../common/project_push.rs"]
mod project_push;

mod cli_execute_stream_e2e;
mod secret_floor_every_sink_e2e;
mod sse_chain_tail_e2e;
mod sse_dispatch_launch_e2e;
mod sse_live_streaming_e2e;
mod sse_thread_events_e2e;
mod ui_live_rebind_e2e;
mod ui_operator_seat_e2e;
mod ui_project_travel_e2e;
mod ui_session_auth_e2e;
