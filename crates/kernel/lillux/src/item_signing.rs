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
            .context("append to the item-signing journal")
    }
    #[cfg(not(unix))]
    {
        let _ = (path, digests);
        anyhow::bail!("the item-signing journal is unavailable on this OS")
    }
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
}
