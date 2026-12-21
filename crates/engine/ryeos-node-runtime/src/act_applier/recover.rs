//! What a crash leaves between an act's steps, and how it is settled. A
//! staged file is `pending/<seq>` in the log's directory, named by the
//! sequence of the entry it belongs to.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

use crate::authority_log::{AuthorityLog, authority_log_dir};

/// What [`recover`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoverReport {
    /// Staged files renamed onto their targets: the entry was logged and
    /// the rename had not happened.
    pub finished: Vec<u64>,
    /// Staged files removed: their entry was never logged, or the rename
    /// had already happened.
    pub discarded: Vec<u64>,
}

pub(super) fn pending_dir(app_root: &Path) -> PathBuf {
    authority_log_dir(app_root).join("pending")
}

pub(super) fn staged_path(app_root: &Path, seq: u64) -> PathBuf {
    pending_dir(app_root).join(seq.to_string())
}

/// Rename the staged file onto its target, then sync the target's
/// directory.
pub(super) fn publish(staged: &Path, target: &Path) -> Result<()> {
    let parent = target
        .parent()
        .context("an act's target has a parent directory")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    std::fs::rename(staged, target)
        .with_context(|| format!("rename {} onto {}", staged.display(), target.display()))?;
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("sync {}", parent.display()))?;
    Ok(())
}

/// Settle every staged file: rename it when its entry is logged, its bytes
/// are the entry's `after` and the target still holds `before`; remove it
/// when the target already holds `after` or no entry names it. Anything
/// else is `authority_act_torn`, and the node does not open.
pub(super) fn recover(app_root: &Path, log: &AuthorityLog) -> Result<RecoverReport> {
    let mut report = RecoverReport::default();
    let dir = pending_dir(app_root);
    let read = match std::fs::read_dir(&dir) {
        Ok(read) => read,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(error) => return Err(error).with_context(|| format!("read {}", dir.display())),
    };
    let mut staged = Vec::new();
    for item in read {
        let item = item?;
        let name = item.file_name().to_string_lossy().into_owned();
        let Ok(seq) = name.parse::<u64>() else {
            bail!(
                "authority_act_torn: {} is not a staged act",
                item.path().display()
            );
        };
        staged.push(seq);
    }
    staged.sort_unstable();
    for seq in staged {
        let path = staged_path(app_root, seq);
        let entry = log.entries().iter().find(|entry| entry.envelope.seq == seq);
        let Some(entry) = entry else {
            std::fs::remove_file(&path)?;
            report.discarded.push(seq);
            continue;
        };
        let Some(body) = &entry.body else {
            bail!("authority_act_torn: staged act {seq} names an entry whose body is gone");
        };
        let Some(file) = body.act.get("file").and_then(|file| file.as_str()) else {
            bail!("authority_act_torn: staged act {seq} names an entry that writes no file");
        };
        let target = app_root.join(super::relative_target(Path::new(file))?);
        let current = super::file_digest(&target)?;
        let staged_digest = super::file_digest(&path)?;
        if current.is_some() && current == body.after {
            std::fs::remove_file(&path)?;
            report.discarded.push(seq);
        } else if staged_digest == body.after && current == body.before {
            publish(&path, &target)?;
            report.finished.push(seq);
        } else {
            bail!(
                "authority_act_torn: staged act {seq} for {file}: the target holds neither the \
                 entry's before nor its after, or the staged bytes are not its after"
            );
        }
    }
    Ok(report)
}
