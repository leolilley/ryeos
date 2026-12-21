//! What a crash leaves between an act's steps, and how it is settled. An
//! act's staged files are `pending/<seq>/<n>` in the log's directory: the
//! sequence of the entry they belong to, and each file's place in the act.
//! A staged file still there is a change not yet published. A directory an
//! act puts in place stays where it was built, beside its target, and its
//! staged file is a marker.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use serde_json::Value;

use crate::authority_log::{AuthorityLog, authority_log_dir};

/// What [`recover`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoverReport {
    /// Acts whose entry was logged and some change not yet published; the
    /// changes left were published.
    pub finished: Vec<u64>,
    /// Acts whose staging was removed: their entry was never logged, or
    /// every change had already been published.
    pub discarded: Vec<u64>,
}

pub(super) fn pending_dir(app_root: &Path) -> PathBuf {
    authority_log_dir(app_root).join("pending")
}

pub(super) fn staging_dir(app_root: &Path, seq: u64) -> PathBuf {
    pending_dir(app_root).join(seq.to_string())
}

pub(super) fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("sync {}", dir.display()))
}

fn parent_of(target: &Path) -> Result<&Path> {
    target
        .parent()
        .context("an act's target has a parent directory")
}

/// Rename the staged file onto its target, then sync the target's
/// directory.
pub(super) fn publish(staged: &Path, target: &Path) -> Result<()> {
    let parent = parent_of(target)?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    std::fs::rename(staged, target)
        .with_context(|| format!("rename {} onto {}", staged.display(), target.display()))?;
    sync_dir(parent)
}

/// Remove the target a removal names, sync its directory, then drop the
/// removal's marker.
pub(super) fn unpublish(marker: &Path, target: &Path) -> Result<()> {
    match std::fs::remove_file(target) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("remove {}", target.display())),
    }
    sync_dir(parent_of(target)?)?;
    std::fs::remove_file(marker).with_context(|| format!("remove {}", marker.display()))
}

/// Put the built directory in the target's place: exchanged with it when
/// it exists, so the target is whole at every instant, and the retired
/// tree removed; renamed into place when it does not.
pub(super) fn exchange(staged: &Path, target: &Path) -> Result<()> {
    if std::fs::symlink_metadata(target).is_ok() {
        lillux::atomic_exchange_paths(target, staged)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("exchange {} into {}", staged.display(), target.display()))?;
        lillux::remove_dir_all_durable(staged)
            .with_context(|| format!("remove the retired {}", staged.display()))
    } else {
        lillux::rename_path_noreplace_durable(staged, target)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("rename {} onto {}", staged.display(), target.display()))
    }
}

/// Remove an act's emptied staging directory and sync the pending one.
pub(super) fn finish(app_root: &Path, staging: &Path) -> Result<()> {
    std::fs::remove_dir_all(staging).with_context(|| format!("remove {}", staging.display()))?;
    sync_dir(&pending_dir(app_root))
}

/// Settle every staged act. With no entry for it, its staging is removed.
/// Otherwise each change still staged is settled in the act's order: a
/// write is renamed onto its target when the staged bytes are its `after`
/// and the target holds its `before`, and dropped when the target already
/// holds `after`; a removal removes a target that holds `before`, and is
/// dropped when the target is gone. Anything else is
/// `authority_act_torn`, and the node does not open.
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
        match name.parse::<u64>() {
            Ok(seq) if item.file_type()?.is_dir() => staged.push(seq),
            _ => bail!(
                "authority_act_torn: {} is not a staged act",
                item.path().display()
            ),
        }
    }
    staged.sort_unstable();
    for seq in staged {
        let staging = staging_dir(app_root, seq);
        let entry = log.entries().iter().find(|entry| entry.envelope.seq == seq);
        let Some(entry) = entry else {
            finish(app_root, &staging)?;
            report.discarded.push(seq);
            continue;
        };
        let Some(body) = &entry.body else {
            bail!("authority_act_torn: staged act {seq} names an entry whose body is gone");
        };
        let Some(files) = body.act.get("files").and_then(Value::as_array) else {
            bail!("authority_act_torn: staged act {seq} names an entry that changes no file");
        };
        let mut published = false;
        for (n, change) in files.iter().enumerate() {
            let staged = staging.join(n.to_string());
            if !staged.exists() {
                continue;
            }
            published |= settle(app_root, seq, change, &staged)?;
        }
        finish(app_root, &staging)?;
        if published {
            report.finished.push(seq);
        } else {
            report.discarded.push(seq);
        }
    }
    Ok(report)
}

/// Settle one staged change; true when it was published now.
fn settle(app_root: &Path, seq: u64, change: &Value, staged: &Path) -> Result<bool> {
    let field = |key: &str| change.get(key).and_then(Value::as_str).map(str::to_owned);
    let Some(file) = field("file") else {
        bail!("authority_act_torn: staged act {seq} lists a change with no file");
    };
    let (before, after) = (field("before"), field("after"));
    let target = app_root.join(super::relative_target(Path::new(&file))?);
    let torn = || {
        anyhow::anyhow!(
            "authority_act_torn: staged act {seq} for {file}: the target holds neither the \
             change's before nor its after, or the staged change is not its after"
        )
    };
    match field("change").as_deref() {
        Some("put") => {
            let current = super::file_digest(&target)?;
            if current.is_some() && current == after {
                std::fs::remove_file(staged)?;
                Ok(false)
            } else if super::file_digest(staged)? == after && current == before {
                publish(staged, &target)?;
                Ok(true)
            } else {
                Err(torn())
            }
        }
        Some("remove") => {
            let current = super::file_digest(&target)?;
            if current.is_none() {
                std::fs::remove_file(staged)?;
                Ok(false)
            } else if current == before {
                unpublish(staged, &target)?;
                Ok(true)
            } else {
                Err(torn())
            }
        }
        Some("tree") => {
            let Some(tree) = field("tree") else {
                bail!("authority_act_torn: staged act {seq} for {file} names no built directory");
            };
            let tree = app_root.join(super::relative_target(Path::new(&tree))?);
            let current = super::tree_digest(&target)?;
            let published = if current.is_some() && current == after {
                // The exchange happened: what is left built is the retired
                // tree, if its removal had not finished.
                if std::fs::symlink_metadata(&tree).is_ok() {
                    lillux::remove_dir_all_durable(&tree)?;
                }
                false
            } else if super::tree_digest(&tree)? == after && current == before {
                exchange(&tree, &target)?;
                true
            } else {
                return Err(torn());
            };
            std::fs::remove_file(staged)?;
            Ok(published)
        }
        _ => bail!("authority_act_torn: staged act {seq} for {file} names no known change"),
    }
}
