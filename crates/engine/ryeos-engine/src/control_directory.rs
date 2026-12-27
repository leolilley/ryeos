//! The superseded name of the ryeos control directory.
//!
//! The control directory of every space (a node's app root, a project, a
//! bundle) is [`crate::AI_DIR`]. Its earlier name is kept here, and only here,
//! so the daemon and the CLI can refuse a root that has only the old one.
//! Nothing here renames it: the owner renames the directory by hand. A node's
//! bundle registrations name paths under it, so a node then runs
//! `ryeos node reissue-registrations`; ryeos itself never renames or reads the
//! old directory.

use std::path::Path;

/// The control directory's name before it became `.ryeos`. Read only to refuse it.
pub const SUPERSEDED_CONTROL_DIR: &str = ".ai";

/// A root that holds only the superseded control directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlDirectorySuperseded {
    pub root: std::path::PathBuf,
}

impl ControlDirectorySuperseded {
    pub const CODE: &'static str = "control_directory_superseded";
}

impl std::fmt::Display for ControlDirectorySuperseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} has {SUPERSEDED_CONTROL_DIR}/ but no {}/; ryeos reads only {}/ and never renames it. \
             Rename {SUPERSEDED_CONTROL_DIR}/ to {}/ yourself; on a node, then run `ryeos node reissue-registrations --confirm`",
            Self::CODE,
            self.root.display(),
            crate::AI_DIR,
            crate::AI_DIR,
            crate::AI_DIR,
        )
    }
}

impl ControlDirectorySuperseded {
    /// What `ryeos init` says of the same root: init is the act that carries a
    /// renamed node's registrations across, so it is named instead of a
    /// command that only moves them.
    pub fn for_init(&self) -> String {
        format!(
            "{}: {} has {SUPERSEDED_CONTROL_DIR}/ but no {}/; ryeos init would set up a second node identity beside it and never renames it. \
             Rename {SUPERSEDED_CONTROL_DIR}/ to {}/ yourself with the node stopped, then run `ryeos init` again as the node's first holder",
            Self::CODE,
            self.root.display(),
            crate::AI_DIR,
            crate::AI_DIR,
        )
    }
}

impl std::error::Error for ControlDirectorySuperseded {}

/// Which control directories a root holds, read without following a final
/// symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlDirectories {
    pub current: bool,
    pub superseded: bool,
}

impl ControlDirectories {
    pub fn observe(root: &Path) -> Self {
        let present = |name: &str| {
            std::fs::symlink_metadata(root.join(name))
                .map(|metadata| metadata.file_type().is_dir())
                .unwrap_or(false)
        };
        Self {
            current: present(crate::AI_DIR),
            superseded: present(SUPERSEDED_CONTROL_DIR),
        }
    }

    /// Both present: the current one wins, and doctor says so.
    pub fn both(&self) -> bool {
        self.current && self.superseded
    }
}

/// Refuse a root whose only control directory is the superseded one. A root
/// with neither (not yet initialised) or with the current one passes.
pub fn refuse_superseded_control_directory(root: &Path) -> Result<(), ControlDirectorySuperseded> {
    let observed = ControlDirectories::observe(root);
    if observed.superseded && !observed.current {
        return Err(ControlDirectorySuperseded {
            root: root.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_superseded_directory_is_refused_and_nothing_is_renamed() {
        let root = tempfile::tempdir().unwrap();
        assert!(refuse_superseded_control_directory(root.path()).is_ok());

        std::fs::create_dir(root.path().join(SUPERSEDED_CONTROL_DIR)).unwrap();
        let refused = refuse_superseded_control_directory(root.path()).unwrap_err();
        assert!(
            refused
                .to_string()
                .starts_with("control_directory_superseded:")
        );
        assert!(root.path().join(SUPERSEDED_CONTROL_DIR).is_dir());
        assert!(!root.path().join(crate::AI_DIR).exists(), "never renamed");

        std::fs::create_dir(root.path().join(crate::AI_DIR)).unwrap();
        assert!(refuse_superseded_control_directory(root.path()).is_ok());
        assert!(ControlDirectories::observe(root.path()).both());
    }

    #[test]
    fn the_init_refusal_names_the_rename_and_init_and_keeps_the_code() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(SUPERSEDED_CONTROL_DIR)).unwrap();
        let said = refuse_superseded_control_directory(root.path())
            .unwrap_err()
            .for_init();
        assert!(said.starts_with("control_directory_superseded:"), "{said}");
        assert!(said.contains("Rename .ai/ to .ryeos/"), "{said}");
        assert!(said.contains("run `ryeos init` again"), "{said}");
        assert!(!said.contains("reissue"), "{said}");
    }
}
