//! The prepared `ryeos` CLI, run from an install layout.
//!
//! The lifecycle verbs (`init`, `start`, `stop`, `node host setup`) are items
//! of the installed package, read from `<prefix>/share/ryeos` beside
//! `<prefix>/bin/ryeos`. A binary in the build tree has no package beside
//! it, so the integration tests run the CLI from a prefix that holds hard
//! links to the prepared `ryeos` and `ryeosd` and a `share/ryeos` that names
//! the workspace's bundle tree. Its directory name carries the two binaries'
//! inodes, so a prefix is reused only for the very files it links and a
//! rebuilt binary gets a new one; it is made under a private name and
//! renamed into place, so concurrent test processes never see half of one.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// `<prefix>/bin/ryeos` of the install layout for `cli` and `ryeosd`, with
/// `share` as its package.
pub fn installed(cli: &Path, ryeosd: &Path, share: &Path) -> std::io::Result<PathBuf> {
    let parent = cli.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "the CLI has no directory")
    })?;
    let identity = |path: &Path| -> std::io::Result<String> {
        let metadata = std::fs::metadata(path)?;
        Ok(format!("{}-{}", metadata.dev(), metadata.ino()))
    };
    let prefix = parent.join(format!(
        "ryeos-test-install-{}-{}",
        identity(cli)?,
        identity(ryeosd)?
    ));
    let binary = prefix.join("bin").join("ryeos");
    if binary.is_file() {
        return Ok(binary);
    }
    let staging = tempfile::Builder::new()
        .prefix(".ryeos-test-install-")
        .tempdir_in(parent)?;
    let bin = staging.path().join("bin");
    std::fs::create_dir(&bin)?;
    link_or_copy(cli, &bin.join("ryeos"))?;
    link_or_copy(ryeosd, &bin.join("ryeosd"))?;
    std::fs::create_dir(staging.path().join("share"))?;
    std::os::unix::fs::symlink(share, staging.path().join("share").join("ryeos"))?;
    match std::fs::rename(staging.path(), &prefix) {
        Ok(()) => {
            // The staging directory is now the prefix; nothing is left to
            // remove.
            let _ = staging.keep();
        }
        // Another process put the same prefix in place first.
        Err(_) if binary.is_file() => {}
        Err(error) => return Err(error),
    }
    Ok(binary)
}

fn link_or_copy(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::hard_link(source, destination)
        .or_else(|_| std::fs::copy(source, destination).map(|_| ()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_links_both_binaries_and_names_the_package_and_is_reused() {
        let root = tempfile::tempdir().unwrap();
        let cli = root.path().join("ryeos");
        let ryeosd = root.path().join("ryeosd");
        std::fs::write(&cli, b"cli").unwrap();
        std::fs::write(&ryeosd, b"daemon").unwrap();
        let share = root.path().join("bundles");
        std::fs::create_dir(&share).unwrap();

        let binary = installed(&cli, &ryeosd, &share).unwrap();
        let prefix = binary.parent().unwrap().parent().unwrap();
        assert_eq!(std::fs::read(&binary).unwrap(), b"cli");
        assert_eq!(std::fs::read(prefix.join("bin/ryeosd")).unwrap(), b"daemon");
        assert_eq!(
            std::fs::canonicalize(prefix.join("share/ryeos")).unwrap(),
            std::fs::canonicalize(&share).unwrap()
        );
        assert_eq!(installed(&cli, &ryeosd, &share).unwrap(), binary);

        // A rebuilt CLI is a new file, so it gets its own prefix.
        std::fs::remove_file(&cli).unwrap();
        std::fs::write(&cli, b"cli 2").unwrap();
        let rebuilt = installed(&cli, &ryeosd, &share).unwrap();
        assert_ne!(rebuilt, binary);
        assert_eq!(std::fs::read(&rebuilt).unwrap(), b"cli 2");
    }
}
