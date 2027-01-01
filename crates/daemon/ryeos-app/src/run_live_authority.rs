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
use crate::run_stop::{StopReason, StopWhen, StoppedStep, stop_at_step};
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
    "runtime.request_input",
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

/// The code a running thread's act is refused with when its owner's grant
/// no longer admits it and the node's policy stops such a run at its next
/// step: the runtime parks the run before the refused step, and it resumes
/// there once the owner holds the capability again.
pub const RUN_WAITING_ON_CAPABILITY: &str = ryeos_runtime::callback::RUN_WAITING_ON_CAPABILITY_CODE;

/// Judge a running thread's act against its owner's live grant: the key the
/// thread acts for, read from its own row, with the owner from its chain's
/// stamp, must still be admitted to run the thread's item. A grant withdrawn
/// or narrowed below that since launch is refused, as [`stop_refusal`] says.
pub fn judge_running_act(state: &AppState, cap: &CallbackCapability) -> Result<(), LaunchRefusal> {
    judge_and_stop(state, &cap.thread_id, cap.item_ref.as_deref(), &[])
}

/// Judge the step a running thread's act starts: the owner's live grant must
/// hold `step_capabilities` (the called item's own execute capability) as
/// well as the thread's item. Refused as [`stop_refusal`] says.
pub fn judge_running_step(
    state: &AppState,
    cap: &CallbackCapability,
    step_capabilities: &[String],
) -> Result<(), LaunchRefusal> {
    judge_and_stop(
        state,
        &cap.thread_id,
        cap.item_ref.as_deref(),
        step_capabilities,
    )
}

fn judge_and_stop(
    state: &AppState,
    thread_id: &str,
    item_ref: Option<&str>,
    step_capabilities: &[String],
) -> Result<(), LaunchRefusal> {
    judge_running_thread(state, thread_id, item_ref, step_capabilities).map_err(|refusal| {
        stop_refusal(state, refusal, |code, message| {
            stop_at_step(
                state,
                StoppedStep {
                    thread_id,
                    when: StopWhen::BeforeStep,
                    item_ref,
                    step_capabilities,
                    refused_code: code,
                    message,
                },
                StopReason::OwnerGrantNarrowed,
            )
            .map(drop)
        })
    })
}

/// What a refused act answers. Under the node's `next_step` policy the run
/// is stopped before the step (`stop` records it) and the refusal is
/// [`RUN_WAITING_ON_CAPABILITY`], naming the one check's own code and why, so
/// the runtime parks the run there. Under `at_once`, or when the policy
/// cannot be read, it stays the check's own refusal and the step fails. A
/// refusal because the machine cannot judge, or cannot record the stop, is
/// [`LaunchRefusal::Unavailable`].
pub fn stop_refusal(
    state: &AppState,
    refusal: LaunchRefusal,
    stop: impl FnOnce(&str, &str) -> Result<(), LaunchRefusal>,
) -> LaunchRefusal {
    use ryeos_node_runtime::node_policy::sections::authority_change::{
        AuthorityChangePolicy, RunOnGrantNarrowing,
    };
    let LaunchRefusal::Refused { code, message } = refusal else {
        return refusal;
    };
    match state.node_policy.require::<AuthorityChangePolicy>() {
        Ok(policy) if policy.run_on_grant_narrowing == RunOnGrantNarrowing::NextStep => {
            if let Err(unrecorded) = stop(code, &message) {
                return unrecorded;
            }
            LaunchRefusal::refused(
                RUN_WAITING_ON_CAPABILITY,
                format!(
                    "{code}: {message}; the run waits before this step until its owner holds \
                     the capability again"
                ),
            )
        }
        _ => LaunchRefusal::Refused { code, message },
    }
}

/// [`judge_running_act`] for the thread `thread_id` running `item_ref`, with
/// the step's own `step_capabilities`, before any policy reading.
pub fn judge_running_thread(
    state: &AppState,
    thread_id: &str,
    item_ref: Option<&str>,
    step_capabilities: &[String],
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
        &LaunchInputs::for_launch(
            state,
            acting,
            None,
            item.as_ref(),
            step_capabilities,
            &[thread_id],
        ),
    )
}

#[cfg(test)]
#[path = "run_live_authority_tests.rs"]
pub(crate) mod tests;
