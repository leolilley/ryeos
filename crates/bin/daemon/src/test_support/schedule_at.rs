//! Registering an `at` schedule from a test without racing the clock.
//!
//! The time is read at the moment of registration. A loaded runner can spend
//! longer than the margin between reading the clock and the daemon judging
//! the time, and the daemon then refuses the registration as
//! `schedule_timestamp_past`. That refusal is the one case retried, with a
//! fresh time, up to four times; every other answer is returned as it is.

use anyhow::Result;
use serde_json::Value;

use super::DaemonHarness;

const ATTEMPTS: usize = 4;
const PAST: &str = "schedule_timestamp_past";

/// Post `service:scheduler/register` with `params["expression"]` set to
/// `margin_ms` after the clock read made for this attempt.
pub async fn register_at(
    h: &DaemonHarness,
    margin_ms: i64,
    mut params: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        params["expression"] = Value::String(
            ryeos_effect_contract::rfc3339::format_unix_millis(
                lillux::time::timestamp_millis() + margin_ms,
            )
            .map_err(|e| anyhow::anyhow!("format fire time: {e}"))?,
        );
        let (status, body) = h
            .post_execute("service:scheduler/register", ".", params.clone())
            .await?;
        // The refusal's own `code` field, never text that merely quotes it.
        if attempt < ATTEMPTS
            && status == reqwest::StatusCode::BAD_REQUEST
            && body.get("code").and_then(Value::as_str) == Some(PAST)
        {
            eprintln!(
                "register_at: attempt {attempt} of {ATTEMPTS} refused as {PAST} \
                 with a {margin_ms} ms margin; retrying with a fresh time"
            );
            continue;
        }
        return Ok((status, body));
    }
}
