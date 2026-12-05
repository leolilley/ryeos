//! The one in-process path for signing items with a person key.
//!
//! Items are signed in the command's own process, never by the wallet agent.
//! The key comes from a key file opened with a password asked fresh every time
//! (nothing is installed or cached, even within the process) and is zeroed when
//! the returned key is dropped. An invocation over many items prompts once; the
//! prompt names the count and the first and last digests. Each signed digest is
//! appended to a local journal under the user's state directory (never in a
//! repository): time, pid, executable and digest.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};

use crate::crypto::SigningKey;
use crate::crypto::key_file::{self, KeyFileAlgorithm, Unlock};
use crate::wallet_host::Zeroizing;

/// The prompt text for an item-signing invocation: the key, and for a batch
/// the count and the first and last digests.
pub fn prompt_text(path: &Path, batch: Option<(usize, &str, &str)>) -> String {
    match batch {
        Some((count, first, last)) => format!(
            "signing {count} items (first {first}, last {last}) with {}",
            path.display()
        ),
        None => format!("signing items with {}", path.display()),
    }
}

/// Open the key file at `path` for item signing. `ask` is given the prompt
/// text and returns the password; it is called exactly once, every time.
pub fn fresh_item_signing_key(
    path: &Path,
    batch: Option<(usize, &str, &str)>,
    ask: impl FnOnce(&str) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<SigningKey> {
    let password = ask(&prompt_text(path, batch))?;
    open_with(path, &Unlock::none().with_password(&password))
}

/// [`fresh_item_signing_key`] asking at the controlling terminal, no echo.
pub fn fresh_item_signing_key_at_terminal(
    path: &Path,
    batch: Option<(usize, &str, &str)>,
) -> Result<SigningKey> {
    fresh_item_signing_key(path, batch, |purpose| {
        crate::wallet_host::read_password_no_echo(&format!("Password for {purpose}: "))
    })
}

/// Open the key file at `path` for item signing with an explicit unlock and no
/// prompt. For tests only: it is not compiled into a production build.
#[cfg(any(test, feature = "test-support"))]
pub fn item_signing_key_with_unlock(path: &Path, unlock: &Unlock) -> Result<SigningKey> {
    open_with(path, unlock)
}

fn open_with(path: &Path, unlock: &Unlock) -> Result<SigningKey> {
    let opened = key_file::open_path(path, unlock)?;
    anyhow::ensure!(
        opened.algorithm == KeyFileAlgorithm::Ed25519,
        "the key file does not hold an Ed25519 key"
    );
    Ok(crate::crypto::signing_key_from_seed(opened.seed()))
}

/// The local journal of item signatures: `<state dir>/ryeos/item-signing.journal`,
/// where the state dir is `XDG_STATE_HOME` or `~/.local/state`.
pub fn journal_path() -> Result<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|home| home.join(".local").join("state"))
        })
        .context("no state directory for the item-signing journal")?;
    Ok(state.join("ryeos").join("item-signing.journal"))
}

/// Append one line per digest to the default journal.
pub fn journal_digests(digests: &[String]) -> Result<()> {
    journal_digests_at(&journal_path()?, digests)
}

/// Append one line per digest to the journal at `path`, created 0600 in a
/// directory created 0700: `<time> pid=<pid> exe=<path> digest=<digest>`.
pub fn journal_digests_at(path: &Path, digests: &[String]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

        if let Some(parent) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open the item-signing journal {}", path.display()))?;
        let executable = std::env::current_exe()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "unknown".to_owned());
        let now = crate::time::iso8601_now();
        let mut text = String::new();
        for digest in digests {
            text.push_str(&format!(
                "{now} pid={} exe={executable} digest={digest}\n",
                std::process::id()
            ));
        }
        file.write_all(text.as_bytes())
            .context("append to the item-signing journal")?;
        file.sync_all().context("sync the item-signing journal")
    }
    #[cfg(not(unix))]
    {
        let _ = (path, digests);
        anyhow::bail!("the item-signing journal is unavailable on this OS")
    }
}

/// How many target names a prompt lists before it shows only the first ten,
/// the last ten and the total.
pub const PROMPT_TARGETS_SHOWN_ALL: usize = 20;

/// The consent prompt for `targets`: the count and the refs or paths; more
/// than [`PROMPT_TARGETS_SHOWN_ALL`] show the first 10, the last 10 and the
/// total.
pub fn consent_prompt_text(path: &Path, targets: &[String]) -> String {
    let listed = if targets.len() > PROMPT_TARGETS_SHOWN_ALL {
        format!(
            "{} ... {} ({} in all)",
            targets[..10].join(", "),
            targets[targets.len() - 10..].join(", "),
            targets.len()
        )
    } else {
        targets.join(", ")
    };
    format!(
        "signing {} item(s) [{listed}] with {}",
        targets.len(),
        path.display()
    )
}

struct Consent {
    key: [u8; 32],
    remaining: usize,
    journal: PathBuf,
}

static CONSENT: Mutex<Option<Consent>> = Mutex::new(None);

/// Ends the consent of an item-signing invocation when dropped.
pub struct ConsentGuard(());

impl Drop for ConsentGuard {
    fn drop(&mut self) {
        if let Ok(mut held) = CONSENT.lock() {
            *held = None;
        }
    }
}

/// Open the key file for item signing after one prompt that names the count
/// and the targets, and bind the invocation to that consent: the returned key
/// signs at most `cap` times through the item envelope signer; each signature
/// is journalled and synced before it is made, and the signature after the cap
/// is refused `item_signing_over_consented_count`. The guard ends the consent.
pub fn consented_item_signing_key(
    path: &Path,
    targets: &[String],
    cap: usize,
    journal: &Path,
    ask: impl FnOnce(&str) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<(SigningKey, ConsentGuard)> {
    let password = ask(&consent_prompt_text(path, targets))?;
    let key = open_with(path, &Unlock::none().with_password(&password))?;
    install_consent(&key, cap, journal).map(|guard| (key, guard))
}

/// [`consented_item_signing_key`] at the terminal with the default journal.
pub fn consented_item_signing_key_at_terminal(
    path: &Path,
    targets: &[String],
    cap: usize,
) -> Result<(SigningKey, ConsentGuard)> {
    let journal = journal_path()?;
    consented_item_signing_key(path, targets, cap, &journal, |purpose| {
        crate::wallet_host::read_password_no_echo(&format!("Password for {purpose}: "))
    })
}

/// Bind `key` to a consent of `cap` signatures without a prompt. Tests only.
#[cfg(any(test, feature = "test-support"))]
pub fn consent_for_test(key: &SigningKey, cap: usize, journal: &Path) -> Result<ConsentGuard> {
    install_consent(key, cap, journal)
}

fn install_consent(key: &SigningKey, cap: usize, journal: &Path) -> Result<ConsentGuard> {
    let mut held = CONSENT
        .lock()
        .map_err(|_| anyhow::anyhow!("item-signing consent state is poisoned"))?;
    anyhow::ensure!(
        held.is_none(),
        "item_signing_consent_active: an item-signing consent is already in force"
    );
    *held = Some(Consent {
        key: key.verifying_key().to_bytes(),
        remaining: cap,
        journal: journal.to_path_buf(),
    });
    Ok(ConsentGuard(()))
}

/// Called by the item envelope signer before it signs `hash` with `key`.
/// With no consent in force, or for another key, it does nothing. With a
/// consent for this key it spends one signature, writes and syncs the journal
/// record first, and fails closed: `Err(code)` means no signature may be made.
pub(crate) fn before_item_signature(
    key: &ed25519_dalek::VerifyingKey,
    hash: &str,
) -> Result<(), String> {
    let mut held = CONSENT
        .lock()
        .map_err(|_| "item_signing_consent_unavailable".to_owned())?;
    let Some(consent) = held.as_mut() else {
        return Ok(());
    };
    if consent.key != key.to_bytes() {
        return Ok(());
    }
    if consent.remaining == 0 {
        return Err("item_signing_over_consented_count: the invocation already signed every item it was prompted for".to_owned());
    }
    journal_digests_at(&consent.journal, &[hash.to_owned()])
        .map_err(|error| format!("item_signing_journal_failed: {error:#}"))?;
    consent.remaining -= 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::key_file::SlotSpec;

    fn password_key(dir: &Path) -> (PathBuf, SigningKey) {
        let key = crate::crypto::generate_signing_key();
        let path = dir.join("k");
        key_file::create_path(
            &path,
            KeyFileAlgorithm::Ed25519,
            &key.to_bytes(),
            "operator",
            &[SlotSpec::password(b"pw")],
        )
        .unwrap();
        (path, key)
    }

    #[test]
    fn a_batch_prompts_once_and_names_the_count_and_the_first_and_last_digests() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = password_key(dir.path());
        let mut asked = Vec::new();
        let opened = fresh_item_signing_key(&path, Some((3, "aaa", "ccc")), |purpose| {
            asked.push(purpose.to_owned());
            Ok(Zeroizing::new(b"pw".to_vec()))
        })
        .unwrap();
        assert_eq!(opened.verifying_key(), key.verifying_key());
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains("3 items"), "{}", asked[0]);
        assert!(asked[0].contains("first aaa") && asked[0].contains("last ccc"));
        // A second invocation asks again: nothing was kept.
        let mut again = 0;
        fresh_item_signing_key(&path, None, |_| {
            again += 1;
            Ok(Zeroizing::new(b"pw".to_vec()))
        })
        .unwrap();
        assert_eq!(again, 1);
    }

    #[test]
    fn the_test_seam_opens_with_an_explicit_unlock_and_no_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let path = dir.path().join("t");
        let unlock = crate::crypto::write_test_key_file(&path, &key, "operator").unwrap();
        let opened = item_signing_key_with_unlock(&path, &unlock).unwrap();
        assert_eq!(opened.verifying_key(), key.verifying_key());
    }

    #[test]
    fn every_signed_digest_is_journalled_with_time_pid_and_executable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("ryeos").join("j");
        let digests = vec!["a".repeat(64), "b".repeat(64)];
        journal_digests_at(&path, &digests).unwrap();
        journal_digests_at(&path, &digests[..1]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for (line, digest) in lines
            .iter()
            .zip(digests.iter().chain(digests.iter().take(1)))
        {
            assert!(
                line.contains(&format!("pid={}", std::process::id())),
                "{line}"
            );
            assert!(line.contains(" exe="), "{line}");
            assert!(line.ends_with(&format!("digest={digest}")), "{line}");
        }
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn the_signature_after_the_consented_count_is_refused_and_every_one_before_is_journalled() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let journal = dir.path().join("j");
        let _guard = consent_for_test(&key, 2, &journal).unwrap();
        for body in ["one\n", "two\n"] {
            crate::signature::sign_content(body, &key, "#", None);
        }
        let over =
            std::panic::catch_unwind(|| crate::signature::sign_content("three\n", &key, "#", None));
        let message = *over.unwrap_err().downcast::<String>().unwrap();
        assert!(
            message.contains("item_signing_over_consented_count"),
            "{message}"
        );
        let lines = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(lines.lines().count(), 2);
        // Another key is not bound by this consent.
        let other = crate::crypto::generate_signing_key();
        crate::signature::sign_content("four\n", &other, "#", None);
    }

    #[test]
    fn a_failed_journal_write_means_no_signature() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let readonly = dir.path().join("ro");
        std::fs::create_dir(&readonly).unwrap();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o500)).unwrap();
        let key = crate::crypto::generate_signing_key();
        let _guard = consent_for_test(&key, 5, &readonly.join("j")).unwrap();
        let refused =
            std::panic::catch_unwind(|| crate::signature::sign_content("body\n", &key, "#", None));
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();
        let message = *refused.unwrap_err().downcast::<String>().unwrap();
        assert!(message.contains("item_signing_journal_failed"), "{message}");
        assert!(!readonly.join("j").exists());
    }

    #[test]
    fn a_long_target_list_shows_the_first_ten_the_last_ten_and_the_total() {
        let targets: Vec<String> = (0..30).map(|n| format!("t{n}")).collect();
        let text = consent_prompt_text(Path::new("/k"), &targets);
        assert!(text.contains("30 item(s)") && text.contains("30 in all"));
        assert!(text.contains("t9") && !text.contains("t10,"));
        assert!(text.contains("t20") && text.contains("t29"));
        let few: Vec<String> = vec!["a".into(), "b".into()];
        assert!(consent_prompt_text(Path::new("/k"), &few).contains("[a, b]"));
    }
}
