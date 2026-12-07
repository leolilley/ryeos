//! The locked start of a node whose keys need a person's password.
//!
//! A daemon whose node identity key is refused for want of unlock material
//! (a password-sealed key, or a platform secret that was not supplied) does
//! not exit and does not start in the clear. It serves the local control
//! socket as a *locked* node: it answers `lifecycle.status` and
//! `lifecycle.identity_proof` (the unsigned `locked` form) and `node.unlock`,
//! and refuses every other method `node_locked`. It runs and signs nothing.
//! `ryeos node unlock` reads the password at the operator's terminal and
//! sends it over that socket.
//!
//! This module holds the gate the daemon consults and the client call; the
//! socket, the peer credentials and the key-file mechanics live in Lillux.
//!
//! The unlock material is the process's own: a password that opens the node
//! identity key is installed as the process unlock and held in this process's
//! memory only. A daemon restart starts locked again. A kernel keyring cannot
//! hold it across a restart, because a restarted daemon and a same-account
//! process the daemon launched are indistinguishable to the keyring (both are
//! the same user and neither inherits the other's session), so nothing
//! outside the daemon's own memory keeps the secret.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The one method, besides the lifecycle reads, a locked node answers.
pub const UNLOCK_METHOD: &str = "node.unlock";
/// Every other method on a locked node is refused with this code.
pub const CODE_NODE_LOCKED: &str = "node_locked";
/// The peer's account is neither the node account nor the operator's.
pub const CODE_PEER_REFUSED: &str = "node_unlock_peer_refused";
/// The password opens no slot of the node key.
pub const CODE_WRONG: &str = "node_unlock_wrong";
/// Too many wrong passwords in a row: the next attempt waits.
pub const CODE_RATE_LIMITED: &str = "node_unlock_rate_limited";
/// The node is not locked.
pub const CODE_NOT_LOCKED: &str = "node_unlock_not_needed";
/// The request body is not `{"password": "<text>"}`.
pub const CODE_PARAMS_INVALID: &str = "node_unlock_params_invalid";
/// The key file could not be checked for a reason other than a wrong password.
pub const CODE_FAILED: &str = "node_unlock_failed";
/// The node identity key has no password slot, so no password can open it:
/// the node opens only with its platform source.
pub const CODE_NO_PASSWORD_SLOT: &str = "node_unlock_no_password_slot";

/// The startup message of a locked node whose identity key has a password
/// slot.
pub const LOCKED_MESSAGE_PASSWORD: &str =
    "node_locked: the node key is locked; run `ryeos node unlock` to unlock it";
/// The startup message of a locked node whose identity key has no password
/// slot: only its platform source opens it.
pub const LOCKED_MESSAGE_PLATFORM_ONLY: &str = "node_locked: the node key is locked and has no \
     password slot; restart the node with its platform unlock source supplied";

/// Whether the key file at `path` has a password slot, read from its clear
/// header (nothing is unsealed). A file that cannot be read or parsed is
/// refused with the reason.
pub fn key_file_has_password_slot(path: &Path) -> Result<bool> {
    let bytes = lillux::read_regular_file_bounded_no_follow(
        path,
        lillux::crypto::key_file::MAX_KEY_FILE_BYTES,
    )
    .with_context(|| format!("read {}", path.display()))?;
    let header = lillux::crypto::key_file::read_header(&bytes)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("key file {}", path.display()))?;
    Ok(header.slot_kinds.iter().any(|kind| kind == "password"))
}

/// The startup message for a node locked on the identity key at `path`:
/// it names `ryeos node unlock` only when a password can open the key, and
/// otherwise says to restart with the platform source.
pub fn locked_message(identity_key_path: &Path) -> &'static str {
    match key_file_has_password_slot(identity_key_path) {
        Ok(false) => LOCKED_MESSAGE_PLATFORM_ONLY,
        _ => LOCKED_MESSAGE_PASSWORD,
    }
}

/// The first wrong password costs this long; each further one doubles it.
const BACKOFF_BASE: Duration = Duration::from_secs(1);
/// The longest wait after any run of wrong passwords.
const BACKOFF_CAP: Duration = Duration::from_secs(300);
/// Attempts kept for `lifecycle.status` and the doctor.
const RECORDED_ATTEMPTS: usize = 64;

/// The accounts that may unlock a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockAccounts {
    /// The account the daemon runs as.
    pub node_uid: u32,
    /// The account of the configured operator: the owner of the node's app
    /// root, the account that initialized it. `None` when it cannot be read.
    pub operator_uid: Option<u32>,
}

impl UnlockAccounts {
    /// The accounts for the daemon of `app_root`: this process's own account
    /// and the app root's owner.
    pub fn for_app_root(app_root: &Path) -> Self {
        Self {
            node_uid: lillux::current_process_credentials().uid,
            operator_uid: lillux::local_ipc::path_owner_uid(app_root).ok(),
        }
    }

    /// Whether a peer with `uid` may attempt an unlock.
    pub fn admits(&self, uid: u32) -> bool {
        uid == self.node_uid || self.operator_uid == Some(uid)
    }
}

/// How one unlock attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Unlocked,
    WrongPassword,
    PeerRefused,
    RateLimited,
    NotLocked,
    NoPasswordSlot,
    Failed,
}

/// One recorded attempt. Never carries the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttemptRecord {
    pub at: String,
    pub peer_uid: u32,
    pub peer_pid: u32,
    pub outcome: AttemptOutcome,
}

/// A refused unlock, with its stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockRefusal {
    pub code: &'static str,
    pub message: String,
    /// When set, the caller may try again after this long.
    pub retry_after: Option<Duration>,
}

impl std::fmt::Display for UnlockRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for UnlockRefusal {}

struct GateState {
    locked: bool,
    consecutive_failures: u32,
    not_before: Option<Instant>,
    attempts: VecDeque<AttemptRecord>,
}

/// The lock a daemon consults before it answers anything but its lifecycle
/// reads. Created locked; one correct password opens it for good.
pub struct NodeUnlockGate {
    identity_key_path: PathBuf,
    accounts: UnlockAccounts,
    state: Mutex<GateState>,
}

/// The wait after `failures` wrong passwords in a row: 1 s, 2 s, 4 s and so
/// on, never more than five minutes.
pub fn backoff_after(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    let doublings = (failures - 1).min(16);
    BACKOFF_BASE
        .saturating_mul(1u32 << doublings)
        .min(BACKOFF_CAP)
}

impl NodeUnlockGate {
    /// A locked gate for the node identity key at `identity_key_path`.
    pub fn locked(identity_key_path: PathBuf, accounts: UnlockAccounts) -> Self {
        Self {
            identity_key_path,
            accounts,
            state: Mutex::new(GateState {
                locked: true,
                consecutive_failures: 0,
                not_before: None,
                attempts: VecDeque::new(),
            }),
        }
    }

    /// Whether the node is still locked.
    pub fn is_locked(&self) -> bool {
        self.state.lock().map(|state| state.locked).unwrap_or(true)
    }

    /// Whether a person's password can open the node: the identity key has a
    /// password slot. A key whose header cannot be read counts as having one,
    /// so the wording never hides `ryeos node unlock` from a node it might
    /// open; the unlock itself still refuses typed.
    pub fn person_unlock_available(&self) -> bool {
        key_file_has_password_slot(&self.identity_key_path).unwrap_or(true)
    }

    /// The refusal text for a method a locked node does not answer.
    pub fn locked_refusal(&self, method: &str) -> String {
        if self.person_unlock_available() {
            format!(
                "node_locked: the daemon restarted; run `ryeos node unlock` ({method} is refused until then)"
            )
        } else {
            format!(
                "node_locked: the node key has no password slot; restart the node with its platform unlock source supplied ({method} is refused until then)"
            )
        }
    }

    /// Mark the node unlocked by other means (the platform secret arrived).
    pub fn mark_unlocked(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.locked = false;
        }
    }

    /// The recorded attempts, oldest first.
    pub fn attempts(&self) -> Vec<AttemptRecord> {
        self.state
            .lock()
            .map(|state| state.attempts.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn record(state: &mut GateState, peer: lillux::PeerCredentials, outcome: AttemptOutcome) {
        if state.attempts.len() == RECORDED_ATTEMPTS {
            state.attempts.pop_front();
        }
        state.attempts.push_back(AttemptRecord {
            at: lillux::time::iso8601_now(),
            peer_uid: peer.uid,
            peer_pid: peer.pid,
            outcome,
        });
    }

    /// Try to unlock the node with `password`, typed by the peer.
    ///
    /// The peer's account must be the node account or the operator's. A node
    /// whose identity key has no password slot refuses
    /// `node_unlock_no_password_slot` before any Argon2 work, and that refusal
    /// does not count toward the wait. A wrong password counts toward the
    /// wait before the next try; an attempt made inside that wait is refused
    /// without checking the password. Argon2 runs while the gate's lock is
    /// held, so attempts are serialized.
    pub fn unlock(
        &self,
        peer: lillux::PeerCredentials,
        password: &Zeroizing<String>,
        now: Instant,
    ) -> Result<(), UnlockRefusal> {
        let mut state = self.state.lock().map_err(|_| UnlockRefusal {
            code: CODE_FAILED,
            message: "the unlock gate is poisoned".to_owned(),
            retry_after: None,
        })?;
        if !state.locked {
            Self::record(&mut state, peer, AttemptOutcome::NotLocked);
            return Err(UnlockRefusal {
                code: CODE_NOT_LOCKED,
                message: "the node is not locked".to_owned(),
                retry_after: None,
            });
        }
        if !self.accounts.admits(peer.uid) {
            Self::record(&mut state, peer, AttemptOutcome::PeerRefused);
            return Err(UnlockRefusal {
                code: CODE_PEER_REFUSED,
                message: "only the node's account or the operator's account may unlock the node"
                    .to_owned(),
                retry_after: None,
            });
        }
        match key_file_has_password_slot(&self.identity_key_path) {
            Ok(true) => {}
            Ok(false) => {
                Self::record(&mut state, peer, AttemptOutcome::NoPasswordSlot);
                return Err(UnlockRefusal {
                    code: CODE_NO_PASSWORD_SLOT,
                    message: "the node key has no password slot, so no password opens it; \
                              restart the node with its platform unlock source supplied"
                        .to_owned(),
                    retry_after: None,
                });
            }
            Err(error) => {
                Self::record(&mut state, peer, AttemptOutcome::Failed);
                return Err(UnlockRefusal {
                    code: CODE_FAILED,
                    message: format!("check the node key: {error:#}"),
                    retry_after: None,
                });
            }
        }
        if let Some(not_before) = state.not_before
            && now < not_before
        {
            let wait = not_before - now;
            Self::record(&mut state, peer, AttemptOutcome::RateLimited);
            return Err(UnlockRefusal {
                code: CODE_RATE_LIMITED,
                message: format!(
                    "too many wrong passwords; try again in {} s",
                    wait.as_secs() + 1
                ),
                retry_after: Some(wait),
            });
        }
        match lillux::crypto::platform_unlock::password_opens_key_file(
            &self.identity_key_path,
            password.as_bytes(),
        ) {
            Ok(true) => {}
            Ok(false) => {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
                let wait = backoff_after(state.consecutive_failures);
                state.not_before = Some(now + wait);
                Self::record(&mut state, peer, AttemptOutcome::WrongPassword);
                return Err(UnlockRefusal {
                    code: CODE_WRONG,
                    message: "the password does not open the node key".to_owned(),
                    retry_after: Some(wait),
                });
            }
            Err(error) => {
                Self::record(&mut state, peer, AttemptOutcome::Failed);
                return Err(UnlockRefusal {
                    code: CODE_FAILED,
                    message: format!("check the node key: {error:#}"),
                    retry_after: None,
                });
            }
        }
        if let Err(error) =
            lillux::crypto::platform_unlock::install_operator_password_unlock(password.as_bytes())
        {
            Self::record(&mut state, peer, AttemptOutcome::Failed);
            return Err(UnlockRefusal {
                code: CODE_FAILED,
                message: format!("install the unlock: {error}"),
                retry_after: None,
            });
        }
        state.locked = false;
        state.consecutive_failures = 0;
        state.not_before = None;
        Self::record(&mut state, peer, AttemptOutcome::Unlocked);
        Ok(())
    }
}

/// The password carried by a `node.unlock` request: exactly `{"password": text}`.
pub fn password_from_params(params: &Value) -> Result<Zeroizing<String>, UnlockRefusal> {
    let invalid = || UnlockRefusal {
        code: CODE_PARAMS_INVALID,
        message: "node.unlock takes exactly {\"password\": <text>}".to_owned(),
        retry_after: None,
    };
    let object = params.as_object().ok_or_else(invalid)?;
    if object.len() != 1 {
        return Err(invalid());
    }
    let password = object
        .get("password")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if password.is_empty() {
        return Err(invalid());
    }
    Ok(Zeroizing::new(password.to_owned()))
}

/// Send `password` to the locked daemon whose control socket is `uds_path`.
pub async fn send_unlock(uds_path: &Path, password: &Zeroizing<String>) -> Result<()> {
    crate::control::call(
        uds_path,
        UNLOCK_METHOD,
        json!({ "password": password.as_str() }),
        // Argon2 on the daemon's side takes a second or more.
        Duration::from_secs(60),
    )
    .await
    .map(|_| ())
    .map_err(|error| anyhow!("{error:#}"))
    .context("ryeos node unlock failed")
}

/// Whether a daemon answering on `uds_path` is locked (its startup message
/// says so).
pub async fn daemon_is_locked(uds_path: &Path) -> bool {
    crate::control::call(
        uds_path,
        "lifecycle.status",
        json!({}),
        Duration::from_millis(750),
    )
    .await
    .ok()
    .and_then(|status| {
        status["startup"]["message"]
            .as_str()
            .map(|message| message.starts_with(CODE_NODE_LOCKED))
    })
    .unwrap_or(false)
}

/// The running daemon's `system.health` answer, or `None` when no daemon
/// answers (stopped, locked, still starting or busy).
pub async fn daemon_health(uds_path: &Path) -> Option<Value> {
    crate::control::call(
        uds_path,
        "system.health",
        json!({}),
        Duration::from_millis(750),
    )
    .await
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::key_file::{self, KeyFileAlgorithm, SlotSpec};

    fn password_key(dir: &Path, password: &[u8]) -> PathBuf {
        let path = dir.join("private_key.pem");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &[7u8; 32],
            "node",
            &[SlotSpec::password(password)],
        )
        .unwrap();
        path
    }

    fn peer(uid: u32) -> lillux::PeerCredentials {
        lillux::PeerCredentials { pid: 4242, uid }
    }

    fn typed(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    #[test]
    fn the_wait_doubles_from_one_second_and_is_capped() {
        assert_eq!(backoff_after(0), Duration::ZERO);
        assert_eq!(backoff_after(1), Duration::from_secs(1));
        assert_eq!(backoff_after(2), Duration::from_secs(2));
        assert_eq!(backoff_after(3), Duration::from_secs(4));
        assert_eq!(backoff_after(40), BACKOFF_CAP);
    }

    #[test]
    fn only_the_node_account_and_the_operators_are_admitted() {
        let accounts = UnlockAccounts {
            node_uid: 1000,
            operator_uid: Some(1001),
        };
        assert!(accounts.admits(1000));
        assert!(accounts.admits(1001));
        assert!(!accounts.admits(1002));
        assert!(!accounts.admits(0));
        let alone = UnlockAccounts {
            node_uid: 1000,
            operator_uid: None,
        };
        assert!(alone.admits(1000));
        assert!(!alone.admits(1001));
    }

    #[test]
    fn another_account_is_refused_before_the_password_is_looked_at() {
        let dir = tempfile::tempdir().unwrap();
        let path = password_key(dir.path(), b"correct horse");
        let gate = NodeUnlockGate::locked(
            path,
            UnlockAccounts {
                node_uid: 1000,
                operator_uid: Some(1001),
            },
        );
        let refusal = gate
            .unlock(peer(4000), &typed("correct horse"), Instant::now())
            .unwrap_err();
        assert_eq!(refusal.code, CODE_PEER_REFUSED);
        assert!(gate.is_locked());
        let attempts = gate.attempts();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].peer_uid, 4000);
        assert_eq!(attempts[0].outcome, AttemptOutcome::PeerRefused);
        // A refused account does not start the wait of the legitimate one.
        assert_eq!(gate.state.lock().unwrap().consecutive_failures, 0);
    }

    #[test]
    fn a_wrong_password_is_refused_recorded_and_rate_limited() {
        let dir = tempfile::tempdir().unwrap();
        let path = password_key(dir.path(), b"correct horse");
        let uid = lillux::current_process_credentials().uid;
        let gate = NodeUnlockGate::locked(
            path,
            UnlockAccounts {
                node_uid: uid,
                operator_uid: None,
            },
        );
        let start = Instant::now();
        let first = gate
            .unlock(peer(uid), &typed("battery staple"), start)
            .unwrap_err();
        assert_eq!(first.code, CODE_WRONG);
        assert_eq!(first.retry_after, Some(Duration::from_secs(1)));
        // Inside the wait even the right password is not tried.
        let inside = gate
            .unlock(peer(uid), &typed("correct horse"), start)
            .unwrap_err();
        assert_eq!(inside.code, CODE_RATE_LIMITED);
        assert!(gate.is_locked());
        // The second wrong password doubles the wait.
        let second = gate
            .unlock(
                peer(uid),
                &typed("battery staple"),
                start + Duration::from_secs(2),
            )
            .unwrap_err();
        assert_eq!(second.code, CODE_WRONG);
        assert_eq!(second.retry_after, Some(Duration::from_secs(2)));
        let outcomes: Vec<_> = gate.attempts().iter().map(|a| a.outcome).collect();
        assert_eq!(
            outcomes,
            [
                AttemptOutcome::WrongPassword,
                AttemptOutcome::RateLimited,
                AttemptOutcome::WrongPassword
            ]
        );
        for attempt in gate.attempts() {
            let line = serde_json::to_string(&attempt).unwrap();
            assert!(
                !line.contains("battery") && !line.contains("correct"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_node_without_a_password_slot_is_refused_typed_and_never_backs_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &[8u8; 32],
            "node",
            &[SlotSpec::supplied_secret([3u8; 32])],
        )
        .unwrap();
        let uid = lillux::current_process_credentials().uid;
        let gate = NodeUnlockGate::locked(
            path.clone(),
            UnlockAccounts {
                node_uid: uid,
                operator_uid: None,
            },
        );
        let start = Instant::now();
        for _ in 0..3 {
            let refusal = gate
                .unlock(peer(uid), &typed("any password at all"), start)
                .unwrap_err();
            assert_eq!(refusal.code, CODE_NO_PASSWORD_SLOT);
            assert_eq!(refusal.retry_after, None);
            assert!(
                refusal.message.contains("platform unlock source"),
                "{}",
                refusal.message
            );
        }
        assert!(gate.is_locked());
        let state = gate.state.lock().unwrap();
        assert_eq!(state.consecutive_failures, 0);
        assert_eq!(state.not_before, None);
        drop(state);
        assert!(
            gate.attempts()
                .iter()
                .all(|attempt| attempt.outcome == AttemptOutcome::NoPasswordSlot)
        );
        // The locked wording sends a person to the platform source, not to
        // `ryeos node unlock`.
        assert!(!gate.person_unlock_available());
        assert_eq!(locked_message(&path), LOCKED_MESSAGE_PLATFORM_ONLY);
        assert!(!locked_message(&path).contains("ryeos node unlock"));
        let refused = gate.locked_refusal("system.health");
        assert!(refused.starts_with("node_locked"), "{refused}");
        assert!(!refused.contains("ryeos node unlock"), "{refused}");
        assert!(refused.contains("platform unlock source"), "{refused}");
    }

    #[test]
    fn a_node_with_a_password_slot_names_ryeos_node_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private_key.pem");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &[9u8; 32],
            "node",
            &[
                SlotSpec::supplied_secret([3u8; 32]),
                SlotSpec::password(b"a node key password"),
            ],
        )
        .unwrap();
        let gate = NodeUnlockGate::locked(
            path.clone(),
            UnlockAccounts {
                node_uid: 1000,
                operator_uid: None,
            },
        );
        assert!(gate.person_unlock_available());
        assert_eq!(locked_message(&path), LOCKED_MESSAGE_PASSWORD);
        assert!(
            gate.locked_refusal("system.health")
                .contains("ryeos node unlock")
        );
    }

    #[test]
    fn params_carry_exactly_one_nonempty_password() {
        assert_eq!(
            password_from_params(&json!({ "password": "x" }))
                .unwrap()
                .as_str(),
            "x"
        );
        for bad in [
            json!({}),
            json!({ "password": "" }),
            json!({ "password": 5 }),
            json!({ "password": "x", "extra": 1 }),
            json!("x"),
            json!(null),
        ] {
            assert_eq!(
                password_from_params(&bad).unwrap_err().code,
                CODE_PARAMS_INVALID,
                "{bad}"
            );
        }
    }
}
