//! The operator signing key an operator-side process acts with.
//!
//! An operator key is found in one order: the key the process selected
//! explicitly (`RYEOS_CLIENT_KEY`), then the key on the node's volume. A
//! selected key that cannot be used is refused; it never falls back to the
//! volume key. A selected key must be an active operator signer of the node
//! before anything signs with it. A node initialised with `--operator-key`
//! holds a sealed copy of that key at its volume path, so with nothing
//! selected its operator commands sign with that copy.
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

/// [`acting_operator_key_path`] with the selection passed in instead of read
/// from the environment.
pub fn acting_operator_key_path_from(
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
    load_acting_operator_key_from(std::env::var_os(ACTING_KEY_ENV).as_deref(), app_root)
}

/// [`load_acting_operator_key`] with the selection passed in instead of read
/// from the environment.
pub fn load_acting_operator_key_from(
    selected: Option<&std::ffi::OsStr>,
    app_root: &Path,
) -> Result<SigningKey> {
    let acting = acting_operator_key_path_from(selected, app_root)?;
    // One no-follow read, and the bytes it returned are what is opened: no
    // second open of the path after the inspection.
    let bytes = lillux::read_optional_regular_file_bounded_no_follow(&acting.path, 64 * 1024)
        .with_context(|| format!("read the operator key {}", acting.path.display()))?;
    let Some(bytes) = bytes else {
        if acting.selected {
            bail!(
                "client_key_unreadable: the selected key {} does not exist",
                acting.path.display()
            );
        }
        bail!(
            "operator_key_absent: no operator key is selected ({ACTING_KEY_ENV}) and none is on \
             this node's volume at {}",
            acting.path.display()
        );
    };
    let key = lillux::crypto::signing_key_from_key_file_bytes(&bytes)
        .with_context(|| format!("open the operator key {}", acting.path.display()))?;
    if acting.selected {
        let trust = TrustStore::load_node_registry(app_root)
            .context("operator_key_required: read the node's signer registry")?;
        require_active_operator(&key, &trust)?;
    }
    Ok(key)
}

/// Whether the key with this fingerprint is an active operator signer in
/// `trust`. The one judgement every caller that checks a selected key uses.
pub fn is_active_operator(fingerprint: &str, trust: &TrustStore) -> bool {
    matches!(
        trust.signer(fingerprint),
        Some(record)
            if record.role == SignerRole::Operator && record.status == SignerStatus::Active
    )
}

/// Refuse unless `key` is an active operator signer in `trust`.
pub fn require_active_operator(key: &SigningKey, trust: &TrustStore) -> Result<()> {
    let fingerprint = super::compute_fingerprint(&key.verifying_key());
    ensure!(
        is_active_operator(&fingerprint, trust),
        "operator_key_required: the selected key {fingerprint} is not an active operator \
         signer of this node"
    );
    Ok(())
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
    fn with_nothing_selected_the_sealed_volume_key_signs() {
        let root = tempfile::tempdir().unwrap();
        let volume =
            crate::roots::RuntimeRoot::new(root.path().to_path_buf()).operator_signing_key_path();
        std::fs::create_dir_all(volume.parent().unwrap()).unwrap();
        let sealed = SigningKey::from_bytes(&[9; 32]);
        lillux::crypto::create_signing_key_file_from(&volume, "operator", &sealed).unwrap();
        let loaded = load_acting_operator_key_from(None, root.path()).unwrap();
        assert_eq!(loaded.to_bytes(), sealed.to_bytes());
    }

    #[test]
    fn loading_with_a_bad_selection_is_refused_and_never_uses_the_volume_key() {
        let root = tempfile::tempdir().unwrap();
        let volume =
            crate::roots::RuntimeRoot::new(root.path().to_path_buf()).operator_signing_key_path();
        std::fs::create_dir_all(volume.parent().unwrap()).unwrap();
        std::fs::write(&volume, b"not a key").unwrap();
        let error = load_acting_operator_key_from(
            Some(std::ffi::OsStr::new("/nonexistent/acting/key.pem")),
            root.path(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("client_key_unreadable"),
            "{error:#}"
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

    #[test]
    fn only_an_active_operator_signer_is_accepted_as_the_acting_key() {
        use super::super::{SignerRecord, SignerScope};
        let node = SigningKey::from_bytes(&[1; 32]);
        let operator = SigningKey::from_bytes(&[2; 32]);
        let stranger = SigningKey::from_bytes(&[3; 32]);
        let mut record = SignerRecord::new(
            &operator.verifying_key(),
            "operator",
            SignerRole::Operator,
            SignerScope::operator_default(),
            SignerStatus::Active,
        );
        record.event = "e".repeat(64);
        let trust = TrustStore::from_registry(node.verifying_key(), vec![record]).unwrap();
        require_active_operator(&operator, &trust).unwrap();
        let refused = require_active_operator(&stranger, &trust).unwrap_err();
        assert!(
            format!("{refused:#}").starts_with("operator_key_required"),
            "{refused:#}"
        );
    }
}
