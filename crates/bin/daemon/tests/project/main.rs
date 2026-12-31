//! ryeosd integration tests: project push, apply and snapshot launches.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

// The shared helpers below reach the daemon harness as crate::common.
use ryeosd::test_support as common;
#[path = "../common/project_apply.rs"]
mod project_apply;
#[path = "../common/project_push.rs"]
mod project_push;
#[allow(
    dead_code,
    reason = "shared by test binaries; not every binary uses every helper"
)]
#[path = "../common/remote_pair.rs"]
mod remote_pair;

mod admitted_interpreter_e2e;
mod execute_launch_e2e;
mod external_content_bind_selected;
mod external_content_forwarded_binding;
mod external_content_project_binding;
mod objects_read_scope_e2e;
mod project_apply_published_e2e;
mod project_registration_e2e;
mod project_restore_e2e;
mod remote_sync_table_e2e;
mod snapshot_launch_identity_e2e;
mod trace_branch_restore_e2e;
mod tree_read_e2e;
