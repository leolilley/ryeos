//! Asking the person for a password at the terminal.
//!
//! This file and the agent are the only production code that may install the
//! process unlock for a person key; the guard test in Lillux names them. The
//! password is read with echo off from the controlling terminal and is held in
//! zeroing buffers.

use std::path::Path;

use lillux::crypto::key_file::{self, Unlock};
use lillux::wallet_host::{self, Zeroizing};

use super::{WALLET_KEY_UNUSABLE, WALLET_NO_TERMINAL, WALLET_PASSWORD_WRONG, WalletRefusal};

/// Where a password comes from.
pub trait PasswordPrompt: Send + Sync {
    /// Ask for the password of `purpose` (a short description of the key).
    fn password(&self, purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal>;
}

/// The controlling terminal, no echo.
pub struct TerminalPrompt;

impl PasswordPrompt for TerminalPrompt {
    fn password(&self, purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal> {
        wallet_host::read_password_no_echo(&format!("Password for {purpose}: "))
            .map_err(|error| WalletRefusal::new(WALLET_NO_TERMINAL, format!("{error:#}")))
    }
}

/// Map a key-file refusal to the wallet's typed refusal.
pub fn refusal_of(error: &anyhow::Error) -> WalletRefusal {
    match key_file::refusal_code(error) {
        Some("key_file_no_slot_opens") => WalletRefusal::new(
            WALLET_PASSWORD_WRONG,
            "the password does not open this key file",
        ),
        Some(code) => WalletRefusal::new(WALLET_KEY_UNUSABLE, format!("{code}: {error:#}")),
        None => WalletRefusal::new(WALLET_KEY_UNUSABLE, format!("{error:#}")),
    }
}

/// The signing key of the key file at `path` for item signing: the password
/// is asked fresh every time, whatever this process already carries, and is
/// never kept (nothing is installed). The caller signs with the key and drops
/// it, which zeroes it. A process told to sign only through an agent refuses.
pub fn fresh_signing_key(
    path: &Path,
    prompt: &dyn PasswordPrompt,
    agent_only: bool,
) -> Result<lillux::crypto::SigningKey, WalletRefusal> {
    if agent_only {
        return Err(WalletRefusal::new(
            super::WALLET_AGENT_REQUIRED,
            "item signing asks for the password itself and cannot run in an agent-only mode",
        ));
    }
    let password = prompt.password(&format!("signing items with {}", path.display()))?;
    let opened = key_file::open_path(path, &Unlock::none().with_password(&password))
        .map_err(|error| refusal_of(&error))?;
    if opened.algorithm != key_file::KeyFileAlgorithm::Ed25519 {
        return Err(WalletRefusal::new(
            WALLET_KEY_UNUSABLE,
            "the key file does not hold an Ed25519 key",
        ));
    }
    Ok(lillux::crypto::signing_key_from_seed(opened.seed()))
}

/// Keep `password` as this process's unlock material so later loads of the
/// same key in this command do not ask again. Best effort: a process carries
/// one set of unlock material, and a second install is ignored.
pub(super) fn remember_for_process(password: &[u8]) {
    let _ = key_file::install_process_unlock(Unlock::none().with_password(password));
}

/// Make this process able to read the key file at `path` with the ordinary
/// key loaders: nothing to do when the process's unlock material already opens
/// it; otherwise ask for the password, check it opens the file, and install it
/// as the process unlock. Used by the sites that still sign in this process
/// with a key they read themselves.
pub fn unlock_process_for(path: &Path, prompt: &dyn PasswordPrompt) -> Result<(), WalletRefusal> {
    match key_file::open_path(path, &key_file::process_unlock()) {
        Ok(_) => return Ok(()),
        Err(error) if super::resolver::needs_password(&error) => {}
        Err(error) => return Err(refusal_of(&error)),
    }
    let password = prompt.password(&path.display().to_string())?;
    key_file::open_path(path, &Unlock::none().with_password(&password))
        .map_err(|error| refusal_of(&error))?;
    key_file::install_process_unlock(Unlock::none().with_password(&password))
        .map_err(|error| WalletRefusal::new(WALLET_KEY_UNUSABLE, error.to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lillux::crypto::key_file::{KeyFileAlgorithm, SlotSpec};

    use super::*;

    struct Counting(AtomicUsize);
    impl PasswordPrompt for Counting {
        fn password(&self, _purpose: &str) -> Result<Zeroizing<Vec<u8>>, WalletRefusal> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(b"pw".to_vec()))
        }
    }

    #[test]
    fn item_signing_asks_for_the_password_again_every_time_and_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let key = lillux::crypto::generate_signing_key();
        let path = dir.path().join("operator.key");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &key.to_bytes(),
            "operator",
            &[SlotSpec::password(b"pw")],
        )
        .unwrap();
        let prompt = Counting(AtomicUsize::new(0));
        for expected in 1..=3 {
            let opened = fresh_signing_key(&path, &prompt, false).unwrap();
            assert_eq!(opened.verifying_key(), key.verifying_key());
            assert_eq!(prompt.0.load(Ordering::SeqCst), expected);
        }
        // An agent-only mode refuses outright and never asks.
        let before = prompt.0.load(Ordering::SeqCst);
        let refused = fresh_signing_key(&path, &prompt, true).err().unwrap();
        assert_eq!(refused.code(), super::super::WALLET_AGENT_REQUIRED);
        assert_eq!(prompt.0.load(Ordering::SeqCst), before);
    }
}
