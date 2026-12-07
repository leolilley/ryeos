//! The order of a first run, as data, and the terminal-restore helper the
//! host-service step needs.
//!
//! The flow walks [`first_run_steps`] instead of hard-coding the order, so
//! the rule "the host service is provisioned before the node starts" is one
//! tested function.

/// One step of a first run after the welcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstRunStep {
    /// Initialize the node: layout, keys, install.
    Identity,
    /// Protect the keys the identity step created: the wallet password and
    /// the recovery words, shown once. When the identity came from a web
    /// sign-up the same step offers to replace and revoke the web-made words
    /// key with words made on this machine. The step itself is supplied by the
    /// key wallet work; this names where it runs and keeps the order tested.
    KeyCustody,
    /// Show and confirm the node's resource ceilings.
    Ceilings,
    /// Provision the administrator-owned host service.
    HostService,
    /// Start the node.
    Start,
    /// Choose and validate a model provider.
    Provider,
    /// Show the completion screen.
    Complete,
}

/// The ordered steps for this run.
///
/// `needs_host_service` is true when the chosen host class requires process
/// scopes (a class that runs without them has no ceilings to confirm and no
/// service to provision). `service_found` is true when the host already has a service
/// for this app root (never the journal); the ceilings and the
/// provisioning are then skipped.
pub(crate) fn first_run_steps(needs_host_service: bool, service_found: bool) -> Vec<FirstRunStep> {
    let mut steps = vec![FirstRunStep::Identity, FirstRunStep::KeyCustody];
    if needs_host_service && !service_found {
        steps.push(FirstRunStep::Ceilings);
        steps.push(FirstRunStep::HostService);
    }
    steps.extend([
        FirstRunStep::Start,
        FirstRunStep::Provider,
        FirstRunStep::Complete,
    ]);
    steps
}

/// Why a first run stopped before the node started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostServiceOutcome {
    /// The service is provisioned; the run continues to Start.
    Ready,
    /// The person declined, or provisioning failed. The run stops before
    /// Start and prints these lines.
    Stopped { reason: String, next: Vec<String> },
}

/// The lines printed when the host service step stops the run: the typed
/// reason, the exact setup command with the values the person confirmed, then
/// the start command.
pub(crate) fn host_service_stop_lines(
    reason: &str,
    setup_command: &str,
    start_command: &str,
) -> HostServiceOutcome {
    HostServiceOutcome::Stopped {
        reason: reason.to_owned(),
        next: vec![
            format!("next: {setup_command}"),
            format!("next: {start_command}"),
        ],
    }
}

/// Run `work` with the terminal handed back: `leave(state)` first, then
/// `work`, then `enter(state)` on every exit path. A failing `work` keeps its
/// error; a failing `enter` is reported only when `work` succeeded. `state` is
/// whatever `leave` and `enter` both change (the terminal), so neither closure
/// needs to borrow it while the other exists.
pub(crate) fn around<S, T, E>(
    state: &mut S,
    leave: impl FnOnce(&mut S) -> Result<(), E>,
    work: impl FnOnce() -> Result<T, E>,
    enter: impl FnOnce(&mut S) -> Result<(), E>,
) -> Result<T, E> {
    leave(state)?;
    let outcome = work();
    let restored = enter(state);
    match (outcome, restored) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), _) => Err(error),
    }
}

/// What happened to the host-service provisioning, told apart from what
/// happened to the terminal around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProvisionReport {
    Provisioned,
    /// Provisioning itself failed (or the terminal could not be left, so it
    /// never ran).
    Failed(String),
    /// The service was provisioned, but the terminal could not be re-entered.
    ProvisionedTerminalRestoreFailed(String),
}

/// Classify a run through [`around`]. `provisioned` is what the work closure
/// recorded (`None` when it never ran); `around_result` is `around`'s result.
pub(crate) fn provision_report(
    provisioned: Option<Result<(), String>>,
    around_result: Result<(), String>,
) -> ProvisionReport {
    match (provisioned, around_result) {
        (Some(Ok(())), Ok(())) => ProvisionReport::Provisioned,
        (Some(Ok(())), Err(restore)) => ProvisionReport::ProvisionedTerminalRestoreFailed(restore),
        (Some(Err(failure)), _) => ProvisionReport::Failed(failure),
        (None, Err(left)) => ProvisionReport::Failed(left),
        (None, Ok(())) => ProvisionReport::Failed("provisioning did not run".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(steps: &[FirstRunStep], step: FirstRunStep) -> Option<usize> {
        steps.iter().position(|candidate| *candidate == step)
    }

    #[test]
    fn host_service_precedes_start() {
        let steps = first_run_steps(true, false);
        assert!(
            position(&steps, FirstRunStep::Ceilings) < position(&steps, FirstRunStep::HostService)
        );
        assert!(
            position(&steps, FirstRunStep::HostService) < position(&steps, FirstRunStep::Start)
        );
        assert!(
            position(&steps, FirstRunStep::Identity) < position(&steps, FirstRunStep::Ceilings)
        );
    }

    #[test]
    fn key_custody_follows_the_identity_and_precedes_everything_else() {
        for (needs, found) in [(true, false), (true, true), (false, false)] {
            let steps = first_run_steps(needs, found);
            assert_eq!(steps[0], FirstRunStep::Identity);
            assert_eq!(steps[1], FirstRunStep::KeyCustody);
        }
    }

    #[test]
    fn a_class_without_process_scopes_has_neither_step() {
        let steps = first_run_steps(false, false);
        assert_eq!(position(&steps, FirstRunStep::Ceilings), None);
        assert_eq!(position(&steps, FirstRunStep::HostService), None);
        assert!(position(&steps, FirstRunStep::Start).is_some());
    }

    #[test]
    fn a_service_that_is_not_found_reruns_the_step_whatever_the_journal_said() {
        // The journal is not an input: a node whose journal said the service
        // was ready but whose host has none is asked again.
        let steps = first_run_steps(true, false);
        assert!(position(&steps, FirstRunStep::HostService).is_some());
    }

    #[test]
    fn a_ready_service_skips_both_steps() {
        let steps = first_run_steps(true, true);
        assert_eq!(position(&steps, FirstRunStep::Ceilings), None);
        assert_eq!(position(&steps, FirstRunStep::HostService), None);
        assert_eq!(
            steps,
            vec![
                FirstRunStep::Identity,
                FirstRunStep::KeyCustody,
                FirstRunStep::Start,
                FirstRunStep::Provider,
                FirstRunStep::Complete
            ]
        );
    }

    #[test]
    fn a_stopped_host_service_prints_the_setup_command_then_start() {
        let outcome = host_service_stop_lines(
            "host_service_declined",
            "ryeos node host setup --confirm --node-memory-bytes 8GiB",
            "ryeos start",
        );
        assert_eq!(
            outcome,
            HostServiceOutcome::Stopped {
                reason: "host_service_declined".to_owned(),
                next: vec![
                    "next: ryeos node host setup --confirm --node-memory-bytes 8GiB".to_owned(),
                    "next: ryeos start".to_owned()
                ],
            }
        );
    }

    type Log = Vec<&'static str>;

    #[test]
    fn around_restores_on_success() {
        let mut log = Log::new();
        let value: Result<u32, String> = around(
            &mut log,
            |log| {
                log.push("leave");
                Ok(())
            },
            || Ok(7),
            |log| {
                log.push("enter");
                Ok(())
            },
        );
        assert_eq!(value, Ok(7));
        assert_eq!(log, ["leave", "enter"]);
    }

    #[test]
    fn around_restores_when_work_fails_and_keeps_its_error() {
        let mut log = Log::new();
        let value: Result<u32, String> = around(
            &mut log,
            |log| {
                log.push("leave");
                Ok(())
            },
            || Err("sudo failed".to_owned()),
            |log| {
                log.push("enter");
                Err("redraw failed".to_owned())
            },
        );
        assert_eq!(value, Err("sudo failed".to_owned()));
        assert_eq!(log, ["leave", "enter"]);
    }

    #[test]
    fn around_does_not_run_work_when_leaving_fails() {
        let mut log = Log::new();
        let mut worked = false;
        let value: Result<u32, String> = around(
            &mut log,
            |_| Err("raw mode stuck".to_owned()),
            || {
                worked = true;
                Ok(1)
            },
            |log| {
                log.push("enter");
                Ok(())
            },
        );
        assert_eq!(value, Err("raw mode stuck".to_owned()));
        assert!(!worked);
        assert!(log.is_empty());
    }

    #[test]
    fn around_reports_a_failed_restore_after_good_work() {
        let mut unit = ();
        let value: Result<u32, String> = around(
            &mut unit,
            |_| Ok(()),
            || Ok(1),
            |_| Err("redraw failed".to_owned()),
        );
        assert_eq!(value, Err("redraw failed".to_owned()));
    }

    #[test]
    fn a_failed_restore_after_provisioning_is_not_a_provisioning_failure() {
        assert_eq!(
            provision_report(Some(Ok(())), Err("redraw failed".to_owned())),
            ProvisionReport::ProvisionedTerminalRestoreFailed("redraw failed".to_owned())
        );
    }

    #[test]
    fn a_provisioning_failure_wins_over_a_restore_failure() {
        assert_eq!(
            provision_report(
                Some(Err("sudo failed".to_owned())),
                Err("redraw failed".to_owned())
            ),
            ProvisionReport::Failed("sudo failed".to_owned())
        );
    }

    #[test]
    fn leaving_the_terminal_failing_means_provisioning_never_ran() {
        assert_eq!(
            provision_report(None, Err("raw mode stuck".to_owned())),
            ProvisionReport::Failed("raw mode stuck".to_owned())
        );
    }

    #[test]
    fn a_clean_run_is_provisioned() {
        assert_eq!(
            provision_report(Some(Ok(())), Ok(())),
            ProvisionReport::Provisioned
        );
    }
}
