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
pub fn refusal_of(error: &key_file::Error) -> WalletRefusal {
    match key_file::refusal_code(error) {
        Some("key_file_no_slot_opens") => WalletRefusal::new(
            WALLET_PASSWORD_WRONG,
            "the password does not open this key file",
        ),
        Some(code) => WalletRefusal::new(WALLET_KEY_UNUSABLE, format!("{code}: {error:#}")),
        None => WalletRefusal::new(WALLET_KEY_UNUSABLE, format!("{error:#}")),
    }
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
