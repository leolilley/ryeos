//! The live owner judgement of a running thread's act.
//!
//! A thread's callback capability carries the capabilities minted when the
//! thread launched. They say what the run may ask for, not whether its owner
//! may still ask: a grant narrowed or withdrawn after launch does not change
//! them. So every callback method that judges those minted capabilities is
//! also judged here, before its body runs, against the acting key's grant
//! read live through the one check: the owner must still be admitted to run
//! the thread's own item. A child the act launches is judged live again by
//! the launch gate, on the child's own capabilities.
//!
//! Lifecycle and bookkeeping methods (appending events, finalizing,
//! continuation requests, reads) are not judged here, so a refused run can
//! still record how it ended.

use crate::callback_token::CallbackCapability;
use crate::launch_authority::{LaunchInputs, LaunchRefusal, admit_launch};
use crate::state::AppState;

/// The callback methods whose bodies judge a thread's minted capabilities,
/// and so are judged here first against the owner's live grant. A method
/// added to the callback server that judges minted capabilities is listed
/// here; the callback-site guard checks the two against each other.
pub const OWNER_JUDGED_RUNTIME_METHODS: &[&str] = &[
    "runtime.author_item",
    "runtime.bundle_events_append",
    "runtime.bundle_events_materialize_attachment",
    "runtime.bundle_events_read_chain",
    "runtime.bundle_events_scan",
    "runtime.dedicated_session_command",
    "runtime.dispatch_action",
    "runtime.project_snapshot",
    "runtime.spawn_follow_child",
    "runtime.start_dedicated_session",
    "runtime.terminate_dedicated_session",
    "runtime.vault_delete",
    "runtime.vault_get",
    "runtime.vault_list",
    "runtime.vault_put",
];

/// Whether `method` is judged against the owner's live grant.
pub fn is_owner_judged_runtime_method(method: &str) -> bool {
    OWNER_JUDGED_RUNTIME_METHODS.contains(&method)
}

/// Judge a running thread's act against its owner's live grant: the key the
/// thread acts for, read from its own row, with the owner from its chain's
/// stamp, must still be admitted to run the thread's item. A grant withdrawn
/// or narrowed below that since launch is refused with the one check's code.
pub fn judge_running_act(state: &AppState, cap: &CallbackCapability) -> Result<(), LaunchRefusal> {
    judge_running_thread(state, &cap.thread_id, cap.item_ref.as_deref())
}

/// [`judge_running_act`] for the thread `thread_id` running `item_ref`.
pub fn judge_running_thread(
    state: &AppState,
    thread_id: &str,
    item_ref: Option<&str>,
) -> Result<(), LaunchRefusal> {
    let thread = state
        .state_store
        .get_thread(thread_id)
        .map_err(|error| LaunchRefusal::Unavailable(format!("read thread {thread_id}: {error:#}")))?
        .ok_or_else(|| LaunchRefusal::Unavailable(format!("thread {thread_id} is not recorded")))?;
    let acting = thread.requested_by.as_deref().ok_or_else(|| {
        LaunchRefusal::refused(
            "launch_principal_unrecognised",
            format!("thread {thread_id} names no acting key"),
        )
    })?;
    let item = item_ref
        .map(ryeos_engine::canonical_ref::CanonicalRef::parse)
        .transpose()
        .map_err(|error| {
            LaunchRefusal::refused(
                "run_item_unrecognised",
                format!("thread {thread_id} runs an item with no canonical ref: {error}"),
            )
        })?;
    admit_launch(
        state,
        &LaunchInputs::for_launch(state, acting, None, item.as_ref(), &[], &[thread_id]),
    )
}

#[cfg(test)]
#[path = "run_live_authority_tests.rs"]
mod tests;
