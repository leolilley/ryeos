//! The name a UDS request owner carries in the state-task tracker.
//!
//! The owner is admitted before routing judges the request, so the method is
//! the caller's own text. A task still live at the shutdown join is named in
//! the log and in the restart record a person reads, so the label is the
//! method only when it is one the daemon routes, and one fixed label
//! otherwise: nothing a caller sends reaches a record.

/// What an owner for a method the daemon does not route is called.
pub(super) const UNROUTED: &str = "uds:unrouted";

/// The methods the daemon routes on its sockets, as written in `routing.rs`
/// and `dispatch_runtime_method_with_publication`.
const ROUTED_METHODS: &[&str] = &[
    "lifecycle.status",
    "lifecycle.identity_proof",
    "system.health",
    "service.request",
    "runtime.append_event",
    "runtime.append_events",
    "runtime.attach_process",
    "runtime.author_item",
    "runtime.bundle_events_append",
    "runtime.bundle_events_materialize_attachment",
    "runtime.bundle_events_read_chain",
    "runtime.bundle_events_scan",
    "runtime.claim_commands",
    "runtime.complete_command",
    "runtime.consumer_verification_inputs",
    "runtime.consumer_verification_observe",
    "runtime.consumer_verification_settle",
    "runtime.consumer_verification_start",
    "runtime.dedicated_session_command",
    "runtime.dedicated_session_command_observation",
    "runtime.dedicated_session_status",
    "runtime.dispatch_action",
    "runtime.finalize_thread",
    "runtime.get_delegate",
    "runtime.get_facets",
    "runtime.get_thread",
    "runtime.get_thread_events",
    "runtime.mark_running",
    "runtime.poll_input",
    "runtime.project_snapshot",
    "runtime.provider_attempt_get",
    "runtime.provider_attempt_local_stream_control",
    "runtime.provider_attempt_local_stream_next",
    "runtime.provider_attempt_local_stream_start",
    "runtime.provider_attempt_mark_issued",
    "runtime.provider_attempt_prepare",
    "runtime.provider_attempt_release_unissued",
    "runtime.provider_attempt_settle",
    "runtime.publish_artifact",
    "runtime.publish_project_observation",
    "runtime.publish_state_anchor",
    "runtime.read_attachment",
    "runtime.replay_events",
    "runtime.request_continuation",
    "runtime.request_input",
    "runtime.scoped_child_expected_source",
    "runtime.spawn_follow_child",
    "runtime.start_dedicated_session",
    "runtime.submit_command",
    "runtime.terminate_dedicated_session",
    "runtime.vault_delete",
    "runtime.vault_get",
    "runtime.vault_list",
    "runtime.vault_put",
    "runtime.wait_dedicated_session",
];

/// The label for a request owner: the routed method's own name, or [`UNROUTED`].
pub(super) fn request_owner_label(method: &str) -> &'static str {
    ROUTED_METHODS
        .iter()
        .copied()
        .find(|routed| *routed == method)
        .unwrap_or(UNROUTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routed_method_names_its_owner_and_nothing_else_does() {
        assert_eq!(
            request_owner_label("runtime.spawn_follow_child"),
            "runtime.spawn_follow_child"
        );
        for caller_text in [
            "runtime.not_a_method",
            "runtime.spawn_follow_child\nrestart: fine",
            "",
            &"runtime.".repeat(10_000),
        ] {
            assert_eq!(request_owner_label(caller_text), UNROUTED);
        }
    }

    #[test]
    fn every_routed_name_is_still_written_in_the_dispatcher() {
        let dispatcher = include_str!("../server.rs");
        let routing = include_str!("routing.rs");
        for method in ROUTED_METHODS {
            let quoted = format!("\"{method}\"");
            assert!(
                dispatcher.contains(&quoted)
                    || routing.contains(&quoted)
                    || *method == "service.request",
                "{method} is no longer routed"
            );
        }
    }

    /// A method the dispatcher gains without a line in the list would carry
    /// the fixed unrouted label, so the other direction is checked too: every
    /// quoted `runtime.` arm of the dispatcher is in the list.
    #[test]
    fn every_dispatcher_runtime_arm_is_in_the_routed_list() {
        let dispatcher = include_str!("../server.rs");
        let mut arms = 0;
        for line in dispatcher.lines() {
            let line = line.trim_start();
            let Some(rest) = line.strip_prefix("\"runtime.") else {
                continue;
            };
            let Some((name, after)) = rest.split_once('"') else {
                continue;
            };
            if !after.trim_start().starts_with("=>") {
                continue;
            }
            // The feature-only qualification method is not part of the
            // product's routed list.
            if name == "test_phase_cut" {
                continue;
            }
            arms += 1;
            let method = format!("runtime.{name}");
            assert!(
                ROUTED_METHODS.contains(&method.as_str()),
                "{method} is dispatched but not in the routed list"
            );
        }
        assert!(arms > 40, "found only {arms} dispatcher arms");
    }
}
