use anyhow::{Context as _, Result};
use std::sync::OnceLock;
use std::time::Duration;

const VARIABLE: &str = "RYEOSD_TEST_ATTACHED_SNAPSHOT_HOLD_MS";
static BOUND: OnceLock<Option<Duration>> = OnceLock::new();

pub(super) fn initialize_from_env() -> Result<()> {
    let bound = match std::env::var(VARIABLE) {
        Ok(value) => Some(Duration::from_millis(value.parse::<u64>().with_context(
            || format!("{VARIABLE} must be a whole number of milliseconds"),
        )?)),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context(VARIABLE),
    };
    BOUND
        .set(bound)
        .map_err(|_| anyhow::anyhow!("{VARIABLE} was initialized twice"))
}

pub(super) fn bound() -> Option<Duration> {
    BOUND.get().copied().flatten()
}
