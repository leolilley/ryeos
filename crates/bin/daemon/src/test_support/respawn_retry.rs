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
//! What the second start repeats, and when it is not allowed. The daemon binds after part of its
//! bootstrap: offline operations (consumed when applied: a restart that finds nothing queued
//! applies nothing, and a refused request leaves only its receipt), the state lock, the lifecycle
//! marker (the failed start leaves `startup_failed`, read by the next start like any previous
//! exit), and, before the bind, **bundle-set recovery**, which restores the old set or completes
//! the new one and then **consumes the journal** (`recover_for_bootstrap`, `consume_journal` in
//! `main.rs`). A second start after recovery decided something would not see what the first saw,
//! and what it saw (the receipts and log a test reads) could differ. So the retry runs only when
//! the bundle state is exactly what it was before the first attempt and no journal was pending:
//! the journal, the active selection, the init completion and every entry under
//! `transactions` under the control directory are compared before and after (`BundleState`). A refused apply, the case of
//! `bundle_staging_apply_e2e::a_refused_apply_leaves_the_node_booting_without_the_bundle_and_says_why`,
//! changes none of them, so its second start finds the same bundle state and no queued request and
//! boots as the first would have; its assertions read receipts through the API, which hold. A start
//! that applied, restored or completed a bundle set is not retried and fails as it does today.
//! The one other difference is a test that queues two authority-bearing requests for a single
//! restart: each start applies one and stops, so the second start applies the next; that run is
//! red today without the retry.
//!
//! A tweak closure may add arguments and set or remove environment variables; it must not call
//! `env_clear` (not visible on a `Command`), and it must not change the program or the arguments
//! the harness gave. The second command is built through `respawn_command`, so in process-scope
//! mode, where the bind lives in the node's bootstrap config file and not in flags, that config is
//! rewritten for `:0`; then the tweak's own additions are replayed on it. A tweak this module
//! cannot replay exactly (changed base arguments, another working directory) is not retried.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

/// The bundle-set state a start can change before it binds: the journal, the active selection, the
/// init completion, and every entry under the transactions root.
#[derive(PartialEq, Eq)]
pub(super) struct BundleState {
    journal: Option<Vec<u8>>,
    selection: Option<Vec<u8>>,
    init_completion: Option<Vec<u8>>,
    transactions: Vec<PathBuf>,
}

impl BundleState {
    /// Where the active-selection record lives, for the tests that plant one.
    pub(super) fn selection_path(app_root: &Path) -> PathBuf {
        ryeos_app::bundle_set_transaction::active_selection_path(app_root)
    }

    pub(super) fn of(app_root: &Path) -> Self {
        use ryeos_app::bundle_set_transaction as set;
        let read = |path: PathBuf| std::fs::read(path).ok();
        let mut transactions = Vec::new();
        collect(
            &app_root.join(ryeos_engine::AI_DIR).join("transactions"),
            &mut transactions,
        );
        transactions.sort();
        Self {
            journal: read(set::journal_path(app_root)),
            selection: read(Self::selection_path(app_root)),
            init_completion: read(set::init_completion_path(app_root)),
            transactions,
        }
    }

    /// A second start sees what the first saw only if no journal was pending and nothing changed.
    pub(super) fn allows_retry(before: &Self, after: &Self) -> bool {
        before.journal.is_none() && before == after
    }
}

fn collect(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        out.push(path.clone());
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect(&path, out);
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
