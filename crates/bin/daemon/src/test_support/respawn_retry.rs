//! One more try for a respawned test daemon that lost its port.
//!
//! `respawn_bind` keeps the node's old endpoint while a probe finds it free, but the probe is
//! dropped long before the daemon binds (it binds after its bootstrap), so on a loaded runner
//! another process can take the port in between and the replacement dies with
//! `failed to bind <addr>: Address already in use`. When, and only when, the daemon says exactly
//! that for the address the harness gave it, the harness starts it once more on `:0`, which is the
//! fallback `respawn_bind` already takes when the probe sees the port taken, and reports the move
//! through `note_moved_endpoint`.
//!
//! What the second start repeats. The daemon binds early, so the first attempt got only as far as
//! its offline operations, the state lock, the lifecycle marker, stale-socket removal and the
//! runtime paths. Offline operations are consumed when applied (a receipt is written once; a
//! restart that finds nothing queued applies nothing), so the second start never re-applies a
//! request: a test that reads the receipts after one restart sees the first start's receipt. The
//! first attempt exits through `startup_failed`, which the second start reads as a previous exit,
//! like any restart. The one difference is a test that queued two authority-bearing requests for a
//! single restart: each start applies one and stops, so the second start applies the next. That
//! run fails today without the retry, so the retry can change only a run that was already red.
//!
//! A tweak closure may add arguments and set or remove environment variables; it must not call
//! `env_clear` (not visible on a `Command`), and it must not change the program or the arguments
//! the harness gave. The second command is built through `respawn_command`, so in process-scope
//! mode, where the bind lives in the node's bootstrap config file and not in flags, that config is
//! rewritten for `:0`; then the tweak's own additions are replayed on it. A tweak this module
//! cannot replay exactly (changed base arguments, another working directory) is not retried.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use tokio::process::Command;

/// What a command holds that a tweak can change: arguments, environment, working directory.
pub(super) struct Shape {
    args: Vec<OsString>,
    envs: Vec<(OsString, Option<OsString>)>,
    cwd: Option<PathBuf>,
}

impl Shape {
    pub(super) fn of(command: &Command) -> Self {
        let std = command.as_std();
        Self {
            args: std.get_args().map(OsString::from).collect(),
            envs: std
                .get_envs()
                .map(|(key, value)| (key.to_owned(), value.map(OsString::from)))
                .collect(),
            cwd: std.get_current_dir().map(PathBuf::from),
        }
    }
}

/// What a tweak added to the command the harness built.
pub(super) struct Tweak {
    appended_args: Vec<OsString>,
    env_changes: Vec<(OsString, Option<OsString>)>,
}

impl Tweak {
    /// `before` is the command as built, `after` the same command once the tweak ran. `None` when
    /// the tweak did more than add arguments and change environment variables.
    pub(super) fn between(before: &Shape, after: &Shape) -> Option<Self> {
        if after.cwd != before.cwd
            || after.args.len() < before.args.len()
            || after.args[..before.args.len()] != before.args[..]
        {
            return None;
        }
        let env_changes = after
            .envs
            .iter()
            .filter(|entry| !before.envs.contains(entry))
            .cloned()
            .collect();
        Some(Self {
            appended_args: after.args[before.args.len()..].to_vec(),
            env_changes,
        })
    }

    pub(super) fn replay(&self, command: &mut Command) {
        command.args(&self.appended_args);
        for (key, value) in &self.env_changes {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
    }
}

/// The endpoint for a second start, when `stderr` shows the daemon lost the port the harness gave
/// it: the daemon's own two lines for that, `failed to bind <addr>` for exactly this address and,
/// after it, `Address already in use`. Any other exit, another address, or a start that already
/// asked for `:0` returns `None`.
pub(super) fn retry_bind(asked: SocketAddr, stderr: &str) -> Option<SocketAddr> {
    if asked.port() == 0 {
        return None;
    }
    let wanted = format!("failed to bind {asked}");
    let mut lines = stderr.lines();
    lines.find(|line| line.trim_end().ends_with(&wanted))?;
    lines
        .any(|line| line.trim_start().starts_with("Address already in use"))
        .then(|| SocketAddr::new(asked.ip(), 0))
}

/// The error for a respawn whose second start failed too: both attempts, in order.
pub(super) fn both_failed(
    first_bind: SocketAddr,
    first: &anyhow::Error,
    second_bind: SocketAddr,
    second: &anyhow::Error,
) -> anyhow::Error {
    anyhow::anyhow!(
        "the respawned daemon failed twice.\nfirst attempt on {first_bind} lost its port: {first:#}\n\
         second attempt on {second_bind}: {second:#}"
    )
}

#[cfg(test)]
#[path = "respawn_retry_tests.rs"]
mod tests;
