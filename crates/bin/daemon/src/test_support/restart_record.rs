//! Where a test reads a node's restart record from. The record lives in the
//! node's state directory, `<app root>/.ryeos/state`; reading the app root
//! itself finds nothing and so passes whatever the node left.

use std::path::{Path, PathBuf};

/// The state directory under an app root, where the restart record is kept.
pub fn lifecycle_state_dir(app_root: &Path) -> PathBuf {
    app_root.join(".ryeos/state")
}

/// The restart record the node under `app_root` left, if any.
pub fn restart_inhibition_in(
    app_root: &Path,
) -> anyhow::Result<Option<ryeos_node::lifecycle_marker::RestartInhibition>> {
    ryeos_node::lifecycle_marker::read_restart_inhibition(&lifecycle_state_dir(app_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_sees_a_record_and_the_app_root_alone_would_not() {
        let root = tempfile::tempdir().unwrap();
        let state = lifecycle_state_dir(root.path());
        std::fs::create_dir_all(&state).unwrap();
        assert!(restart_inhibition_in(root.path()).unwrap().is_none());
        ryeos_node::lifecycle_marker::inhibit_restart(
            &state,
            "native_custody_unresolved",
            Some("late task"),
        )
        .unwrap();
        let record = restart_inhibition_in(root.path())
            .unwrap()
            .expect("the record is found under the app root");
        assert_eq!(record.reason, "native_custody_unresolved");
        // Reading the app root itself, as the old checks did, finds nothing
        // even now: such a check cannot fail.
        assert!(
            ryeos_node::lifecycle_marker::read_restart_inhibition(root.path())
                .unwrap()
                .is_none()
        );
    }
}
