//! The operator signing key an operator-side process acts with.
//!
//! An operator key is found in one order: the key the process selected
//! explicitly (`RYEOS_CLIENT_KEY`), then the key on the node's volume. A
//! selected key that cannot be used is refused; it never falls back to the
//! volume key. A selected key must be an active operator signer of the node
//! before anything signs with it. A node initialised with a supplied operator
//! key holds no private operator key on its volume, so its operator commands
//! run with the key selected.
//!
//! The selection rules match the client transport's
//! (`ryeos_client_transport::client_signing_key_path`): an absolute path to an
//! owner-only regular file outside the node's own state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::SigningKey;

use super::{SignerRole, SignerStatus, TrustStore};

/// The environment variable that selects the key an operator-side process
/// acts with.
pub const ACTING_KEY_ENV: &str = "RYEOS_CLIENT_KEY";

/// Where the acting operator key is, and whether it was selected explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActingOperatorKeyPath {
    pub path: PathBuf,
    pub selected: bool,
}

/// The acting operator key's path for `app_root`: the selected key when
/// `RYEOS_CLIENT_KEY` is set (validated; never a fallback), otherwise the
/// volume key.
pub fn acting_operator_key_path(app_root: &Path) -> Result<ActingOperatorKeyPath> {
    acting_operator_key_path_from(std::env::var_os(ACTING_KEY_ENV).as_deref(), app_root)
}

fn acting_operator_key_path_from(
    selected: Option<&std::ffi::OsStr>,
    app_root: &Path,
) -> Result<ActingOperatorKeyPath> {
    let Some(selected) = selected else {
        return Ok(ActingOperatorKeyPath {
            path: crate::roots::RuntimeRoot::new(app_root.to_path_buf())
                .operator_signing_key_path(),
            selected: false,
        });
    };
    let path = PathBuf::from(selected);
    ensure!(
        path.is_absolute(),
        "client_key_unreadable: {ACTING_KEY_ENV} must be an absolute path"
    );
    let real = std::fs::canonicalize(&path)
        .with_context(|| format!("client_key_unreadable: resolve {}", path.display()))?;
    let node_state = app_root.join(crate::AI_DIR).join("node");
    if let Ok(node_state) = std::fs::canonicalize(&node_state) {
        ensure!(
            !real.starts_with(&node_state),
            "client_key_unreadable: the key {} is inside the node's own state {}",
            path.display(),
            node_state.display()
        );
    }
    ensure!(
        lillux::regular_file_is_owner_only(&path)
            .with_context(|| format!("client_key_unreadable: inspect {}", path.display()))?,
        "client_key_unreadable: {} is readable by its group or others; make it mode 0600",
        path.display()
    );
    Ok(ActingOperatorKeyPath {
        path,
        selected: true,
    })
}

/// Load the acting operator key for `app_root`. A selected key must be an
/// active operator signer in the node's signer registry; the volume key is
/// the node's own operator key by where it lives.
pub fn load_acting_operator_key(app_root: &Path) -> Result<SigningKey> {
    let acting = acting_operator_key_path(app_root)?;
    if !acting.selected
        && lillux::read_optional_regular_file_bounded_no_follow(&acting.path, 64 * 1024)
            .with_context(|| format!("inspect the operator key {}", acting.path.display()))?
            .is_none()
    {
        bail!(
            "operator_key_absent: no operator key is selected ({ACTING_KEY_ENV}) and none is on \
             this node's volume at {}; a node initialised with --operator-key runs its operator \
             commands with that key selected",
            acting.path.display()
        );
    }
    let key = lillux::crypto::load_signing_key(&acting.path)?;
    if acting.selected {
        let trust = TrustStore::load_node_registry(app_root)
            .context("operator_key_required: read the node's signer registry")?;
        require_active_operator(&key, &trust)?;
    }
    Ok(key)
}

/// Refuse unless `key` is an active operator signer in `trust`.
pub fn require_active_operator(key: &SigningKey, trust: &TrustStore) -> Result<()> {
    let fingerprint = super::compute_fingerprint(&key.verifying_key());
    match trust.signer(&fingerprint) {
        Some(record)
            if record.role == SignerRole::Operator && record.status == SignerStatus::Active =>
        {
            Ok(())
        }
        _ => bail!(
            "operator_key_required: the selected key {fingerprint} is not an active operator \
             signer of this node"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_selection_is_the_volume_key() {
        let root = tempfile::tempdir().unwrap();
        let acting = acting_operator_key_path_from(None, root.path()).unwrap();
        assert!(!acting.selected);
        assert_eq!(
            acting.path,
            crate::roots::RuntimeRoot::new(root.path().to_path_buf()).operator_signing_key_path()
        );
    }

    #[test]
    fn a_relative_or_missing_selection_is_refused_and_never_falls_back() {
        let root = tempfile::tempdir().unwrap();
        for selected in ["relative.pem", "/nonexistent/acting/key.pem"] {
            let error =
                acting_operator_key_path_from(Some(std::ffi::OsStr::new(selected)), root.path())
                    .unwrap_err();
            assert!(
                format!("{error:#}").contains("client_key_unreadable"),
                "{selected}: {error:#}"
            );
        }
    }

    #[test]
    fn a_selection_inside_the_node_state_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let inside = root.path().join(crate::AI_DIR).join("node").join("k.pem");
        std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
        lillux::crypto::create_signing_key(&inside).unwrap();
        let error =
            acting_operator_key_path_from(Some(inside.as_os_str()), root.path()).unwrap_err();
        assert!(
            format!("{error:#}").contains("inside the node's own state"),
            "{error:#}"
        );
    }

    #[test]
    fn an_owner_only_selection_outside_the_node_is_taken() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let key = outside.path().join("operator.pem");
        lillux::crypto::create_signing_key(&key).unwrap();
        let acting = acting_operator_key_path_from(Some(key.as_os_str()), root.path()).unwrap();
        assert!(acting.selected);
        assert_eq!(acting.path, key);
    }
}
