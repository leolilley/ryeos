//! The cure line the doctor adds to a capability it cannot prove, for the
//! capabilities whose refusal has one fixed remedy.

use ryeos_node::capability_report::PROCESS_DAEMON_DUMPABLE;

/// The sentence that follows a refusal of `capability`, when it has one.
pub(crate) fn cure(capability: &str) -> Option<&'static str> {
    match capability {
        PROCESS_DAEMON_DUMPABLE => Some(
            "cure: restart the node with this release's daemon, which clears its dumpable flag \
             at start; if it is still dumpable, the host's sandbox blocks the prctl call that \
             clears it, so lift that restriction or run the node where it is allowed",
        ),
        _ => None,
    }
}
