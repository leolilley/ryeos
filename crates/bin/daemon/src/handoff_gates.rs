use std::sync::Arc;

use anyhow::{Context, Result};
use ryeosd::config::Cli;

pub(super) fn build_handoff_phase_gate(
    cli: &Cli,
) -> Result<Option<Arc<ryeos_app::worker_handoff::test_support::HandoffPhaseGate>>> {
    use std::str::FromStr as _;

    use ryeos_app::worker_handoff::test_support::{
        HANDOFF_PHASE_CUT_FD_ENV, HandoffCrashBoundary, HandoffPhaseGate,
    };

    let descriptor_configured = std::env::var_os(HANDOFF_PHASE_CUT_FD_ENV).is_some();
    let boundary = match (
        descriptor_configured,
        cli.handoff_phase_cut_boundary.as_deref(),
    ) {
        (false, None) => return Ok(None),
        (true, Some(boundary)) => boundary,
        _ => anyhow::bail!("handoff phase-cut boundary and channel must be supplied together"),
    };
    // SAFETY: the test parent minted this exact connected channel through
    // Lillux and consumed its child authority into this daemon spawn.
    let writer =
        unsafe { lillux::take_inherited_duplex_channel_from_env(HANDOFF_PHASE_CUT_FD_ENV) }
            .map_err(anyhow::Error::msg)
            .context("adopt inherited handoff phase-cut channel")?;
    Ok(Some(Arc::new(HandoffPhaseGate::new(
        HandoffCrashBoundary::from_str(boundary)?,
        writer,
    ))))
}

pub(super) fn build_scoped_reserved_attempt_gate(
    cli: &Cli,
) -> Result<Option<Arc<ryeos_app::scoped_producer_start::test_support::ReservedAttemptGate>>> {
    use ryeos_app::scoped_producer_start::test_support::{
        RESERVED_ATTEMPT_GATE_FD_ENV, ReservedAttemptGate,
    };

    let descriptor_configured = std::env::var_os(RESERVED_ATTEMPT_GATE_FD_ENV).is_some();
    match (cli.scoped_reserved_attempt_gate, descriptor_configured) {
        (false, false) => return Ok(None),
        (true, true) => {}
        _ => anyhow::bail!("scoped reserved-attempt gate and channel must be supplied together"),
    }
    // SAFETY: the test parent minted and bound this connected channel through
    // Lillux; the daemon consumes its child authority exactly once.
    let channel =
        unsafe { lillux::take_inherited_duplex_channel_from_env(RESERVED_ATTEMPT_GATE_FD_ENV) }
            .map_err(anyhow::Error::msg)
            .context("adopt inherited scoped reserved-attempt gate channel")?;
    Ok(Some(Arc::new(ReservedAttemptGate::new(channel))))
}
