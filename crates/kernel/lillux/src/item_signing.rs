//! The one in-process path for signing items with a person key.
//!
//! Items are signed in the command's own process, never by the wallet agent.
//! The key comes from a key file opened after one consent that names the exact
//! targets and their count, and is zeroed when the returned key is dropped.
//! The consent is the person typing the password at the controlling terminal,
//! never a line read from standard input; with no controlling terminal the
//! only other form is the person stating the exact count on the command line.
//! Each signed digest is appended to a local journal under the user's state
//! directory (never in a repository): time, pid, executable, consent form and
//! digest.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};

use crate::crypto::SigningKey;
use crate::crypto::key_file::{self, KeyFileAlgorithm, Unlock};
use crate::signature::ItemSigningRefused;
use crate::wallet_host::Zeroizing;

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

/// Which consent an item-signing invocation was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentForm {
    /// The person typed the password at the controlling terminal.
    Terminal,
    /// The person stated the exact count on the command line; no terminal.
    Count,
}

impl ConsentForm {
    /// The word the journal records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "tty",
            Self::Count => "consent-count",
        }
    }
}

/// Append one line per digest to the journal at `path`, created 0600 in a
/// directory created 0700: `<time> pid=<pid> exe=<path> digest=<digest>`.
pub fn journal_digests_at(path: &Path, digests: &[String]) -> Result<()> {
    journal_records_at(path, digests, None)
}

/// [`journal_digests_at`] with the consent form recorded before each digest:
/// `<time> pid=<pid> exe=<path> consent=<tty|consent-count> digest=<digest>`.
fn journal_records_at(path: &Path, digests: &[String], form: Option<ConsentForm>) -> Result<()> {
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
        let consent = match form {
            Some(form) => format!(" consent={}", form.as_str()),
            None => String::new(),
        };
        for digest in digests {
            text.push_str(&format!(
                "{now} pid={} exe={executable}{consent} digest={digest}\n",
                std::process::id()
            ));
        }
        file.write_all(text.as_bytes())
            .context("append to the item-signing journal")?;
        file.sync_all().context("sync the item-signing journal")
    }
    #[cfg(not(unix))]
    {
        let _ = (path, digests, form);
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
    form: ConsentForm,
    /// Digests already signed under this consent: signing the same content
    /// again makes the same signed digest and spends nothing.
    seen: HashSet<String>,
}

static CONSENT: Mutex<Option<Consent>> = Mutex::new(None);

/// Ends the consent of an item-signing invocation when dropped.
#[derive(Debug)]
pub struct ConsentGuard(());

impl Drop for ConsentGuard {
    fn drop(&mut self) {
        if let Ok(mut held) = CONSENT.lock() {
            *held = None;
        }
    }
}

/// Open the key file for item signing after one consent that names the count
/// and the targets, and bind the invocation to it: the returned key signs at
/// most `targets.len()` distinct digests through the item envelope signer; each
/// is journalled and synced before it is signed, and a signature beyond that is
/// refused `item_signing_over_consented_count`. The guard ends the consent.
///
/// With `has_terminal` the person is asked for the password through `ask` (at
/// the controlling terminal) and that is the consent. Without one, the only
/// consent is `consent_count` equal to the exact number of targets, and the key
/// opens with `unlock` (the process's own unlock material) and never with a
/// password read from standard input. A `consent_count` that differs from the
/// number of targets is refused before anything is opened.
pub fn consented_item_signing_key(
    path: &Path,
    targets: &[String],
    consent_count: Option<usize>,
    has_terminal: bool,
    journal: &Path,
    unlock: &Unlock,
    ask: impl FnOnce(&str) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<(SigningKey, ConsentGuard)> {
    if let Some(stated) = consent_count {
        anyhow::ensure!(
            stated == targets.len(),
            "wallet_consent_count_mismatch: --consent-count {stated} but this invocation signs {} item(s)",
            targets.len()
        );
    }
    let (key, form) = if has_terminal {
        let password = ask(&consent_prompt_text(path, targets))?;
        (
            open_with(path, &Unlock::none().with_password(&password))?,
            ConsentForm::Terminal,
        )
    } else if consent_count.is_some() {
        (open_with(path, unlock)?, ConsentForm::Count)
    } else {
        anyhow::bail!(
            "wallet_consent_requires_tty: signing {} item(s) needs the person at a controlling terminal, or --consent-count {} when there is none",
            targets.len(),
            targets.len()
        );
    };
    install_consent(&key, targets.len(), journal, form).map(|guard| (key, guard))
}

/// [`consented_item_signing_key`] at the controlling terminal with the default
/// journal and the process's unlock material.
pub fn consented_item_signing_key_at_terminal(
    path: &Path,
    targets: &[String],
    consent_count: Option<usize>,
) -> Result<(SigningKey, ConsentGuard)> {
    let journal = journal_path()?;
    consented_item_signing_key(
        path,
        targets,
        consent_count,
        crate::wallet_host::has_controlling_terminal(),
        &journal,
        &crate::crypto::key_file::process_unlock(),
        |purpose| crate::wallet_host::read_password_no_echo(&format!("Password for {purpose}: ")),
    )
}

/// Bind `key` to a consent of `cap` signatures without a prompt. Tests only.
#[cfg(any(test, feature = "test-support"))]
pub fn consent_for_test(key: &SigningKey, cap: usize, journal: &Path) -> Result<ConsentGuard> {
    install_consent(key, cap, journal, ConsentForm::Terminal)
}

fn install_consent(
    key: &SigningKey,
    cap: usize,
    journal: &Path,
    form: ConsentForm,
) -> Result<ConsentGuard> {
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
        form,
        seen: HashSet::new(),
    });
    Ok(ConsentGuard(()))
}

/// Called by the item envelope signer before it signs `hash` with `key`.
/// With no consent in force, or for another key, it does nothing. With a
/// consent for this key it spends one signature (none for a digest already
/// signed under it), writes and syncs the journal record first, and fails
/// closed: `Err` means no signature may be made.
pub(crate) fn before_item_signature(
    key: &ed25519_dalek::VerifyingKey,
    hash: &str,
) -> Result<(), ItemSigningRefused> {
    let mut held = CONSENT
        .lock()
        .map_err(|_| ItemSigningRefused::JournalFailed("consent state is poisoned".to_owned()))?;
    let Some(consent) = held.as_mut() else {
        return Ok(());
    };
    if consent.key != key.to_bytes() {
        return Ok(());
    }
    if consent.seen.contains(hash) {
        return Ok(());
    }
    if consent.remaining == 0 {
        return Err(ItemSigningRefused::OverConsentedCount);
    }
    journal_records_at(&consent.journal, &[hash.to_owned()], Some(consent.form))
        .map_err(|error| ItemSigningRefused::JournalFailed(format!("{error:#}")))?;
    consent.remaining -= 1;
    consent.seen.insert(hash.to_owned());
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

    fn refuse_ask(_purpose: &str) -> Result<Zeroizing<Vec<u8>>> {
        panic!("the consent must not be read from a prompt here")
    }

    #[test]
    fn every_refusal_of_the_try_signer_is_typed() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let journal = dir.path().join("j");
        let guard = consent_for_test(&key, 1, &journal).unwrap();
        crate::signature::try_sign_content_with_options("one\n", &key, "#", None, false).unwrap();
        let over = crate::signature::try_sign_content_with_options("two\n", &key, "#", None, false)
            .unwrap_err();
        assert_eq!(over, ItemSigningRefused::OverConsentedCount);
        assert_eq!(over.code(), "item_signing_over_consented_count");
        // The same content again is the same signed digest and spends nothing.
        crate::signature::try_sign_content_with_options("one\n", &key, "#", None, false).unwrap();
        drop(guard);
        let domain = crate::signature::domains::SIGNING_DOMAINS[0];
        let framed = crate::signature::try_sign_content_with_options(
            &format!("{domain}\n"),
            &key,
            "#",
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(framed, ItemSigningRefused::Framed(_)));
        assert_eq!(framed.code(), "item_content_is_framed_message");
    }

    #[test]
    fn a_failed_journal_is_a_typed_refusal() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let readonly = dir.path().join("ro");
        std::fs::create_dir(&readonly).unwrap();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o500)).unwrap();
        let key = crate::crypto::generate_signing_key();
        let guard = consent_for_test(&key, 5, &readonly.join("j")).unwrap();
        let refused =
            crate::signature::try_sign_content_with_options("body\n", &key, "#", None, false)
                .unwrap_err();
        std::fs::set_permissions(&readonly, std::fs::Permissions::from_mode(0o700)).unwrap();
        drop(guard);
        assert!(matches!(refused, ItemSigningRefused::JournalFailed(_)));
        assert_eq!(refused.code(), "item_signing_journal_failed");
    }

    #[test]
    fn with_no_terminal_and_no_count_consent_is_refused_and_nothing_is_read() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let path = dir.path().join("k");
        let unlock = crate::crypto::write_test_key_file(&path, &key, "operator").unwrap();
        let targets = vec!["a".to_owned(), "b".to_owned()];
        let refused = consented_item_signing_key(
            &path,
            &targets,
            None,
            false,
            &dir.path().join("j"),
            &unlock,
            refuse_ask,
        )
        .err()
        .unwrap();
        assert!(
            format!("{refused:#}").contains("wallet_consent_requires_tty"),
            "{refused:#}"
        );
        assert!(!dir.path().join("j").exists());
    }

    #[test]
    fn a_wrong_consent_count_is_refused_before_anything_is_opened() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let path = dir.path().join("k");
        let unlock = crate::crypto::write_test_key_file(&path, &key, "operator").unwrap();
        let targets = vec!["a".to_owned(), "b".to_owned()];
        for has_terminal in [false, true] {
            let refused = consented_item_signing_key(
                &path,
                &targets,
                Some(3),
                has_terminal,
                &dir.path().join("j"),
                &unlock,
                refuse_ask,
            )
            .err()
            .unwrap();
            assert!(
                format!("{refused:#}").contains("wallet_consent_count_mismatch"),
                "{refused:#}"
            );
        }
        assert!(!dir.path().join("j").exists());
    }

    #[test]
    fn the_exact_consent_count_signs_without_a_terminal_and_the_journal_names_the_form() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let key = crate::crypto::generate_signing_key();
        let path = dir.path().join("k");
        let unlock = crate::crypto::write_test_key_file(&path, &key, "operator").unwrap();
        let journal = dir.path().join("j");
        let targets = vec!["a".to_owned(), "b".to_owned()];
        let (opened, guard) = consented_item_signing_key(
            &path,
            &targets,
            Some(2),
            false,
            &journal,
            &unlock,
            refuse_ask,
        )
        .unwrap();
        for body in ["one\n", "two\n"] {
            crate::signature::try_sign_content_with_options(body, &opened, "#", None, false)
                .unwrap();
        }
        let over =
            crate::signature::try_sign_content_with_options("three\n", &opened, "#", None, false)
                .unwrap_err();
        assert_eq!(over, ItemSigningRefused::OverConsentedCount);
        drop(guard);
        let text = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(
            text.lines()
                .all(|line| line.contains(" consent=consent-count "))
        );
    }

    #[test]
    fn a_terminal_consent_is_asked_once_and_the_journal_says_tty() {
        let _serial = SERIAL.lock().unwrap_or_else(|held| held.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let (path, _key) = password_key(dir.path());
        let journal = dir.path().join("j");
        let targets = vec!["a".to_owned()];
        let mut prompts = Vec::new();
        let (opened, guard) = consented_item_signing_key(
            &path,
            &targets,
            None,
            true,
            &journal,
            &Unlock::none(),
            |purpose| {
                prompts.push(purpose.to_owned());
                Ok(Zeroizing::new(b"pw".to_vec()))
            },
        )
        .unwrap();
        assert_eq!(prompts.len(), 1);
        assert!(
            prompts[0].contains("signing 1 item(s) [a]"),
            "{}",
            prompts[0]
        );
        crate::signature::try_sign_content_with_options("one\n", &opened, "#", None, false)
            .unwrap();
        drop(guard);
        let text = std::fs::read_to_string(&journal).unwrap();
        assert!(text.contains(" consent=tty digest="), "{text}");
    }
}
