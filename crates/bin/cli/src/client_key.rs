//! Which key the CLI acts with, and what that key may do to a node's files.
//!
//! `RYEOS_CLIENT_KEY` names the key a client signs with. Everything that goes
//! through the daemon is then authorized by that key's grant, like any other
//! key's. Commands that act directly on a node's files (rotate a key, pin a
//! signer, register a project, reset state) have no daemon to check them: they
//! need the node's operator key, so with another key selected they refuse
//! with `operator_key_required` instead of acting.
//!
//! This is a check on a key, not on what kind of thing holds it. It does not
//! hide the node's own key files from a process that can read them: on a node
//! that does not enclose its processes, a process of the same OS user can still
//! read the operator key, and only running it as another user or inside the
//! enclosure keeps it out.

use std::path::Path;

use ryeos_engine::trust::TrustStore;

use crate::error::CliError;
use crate::transport::signing::{CLIENT_KEY_ENV, client_signing_key_path};

fn refusal(detail: String, fix: impl Into<String>) -> CliError {
    CliError::Local {
        detail,
        fix: fix.into(),
    }
}

/// The operator-key requirement for a key with this fingerprint under this
/// node's signer registry.
pub fn operator_key_required(fingerprint: &str, trust: &TrustStore) -> Result<(), CliError> {
    if ryeos_engine::trust::is_active_operator(fingerprint, trust) {
        return Ok(());
    }
    Err(refusal(
        format!(
            "operator_key_required: this command acts on the node's own files and needs the \
             node's operator key, but {CLIENT_KEY_ENV} selects key {fingerprint}, which is not \
             an active operator signer of this node"
        ),
        format!("run it without {CLIENT_KEY_ENV}, as the operator"),
    ))
}

/// Require that the key this process acts with is the node's active operator
/// signer. With no key selected the operator key is the key, and this passes.
pub fn require_operator_key(app_root: &Path) -> Result<(), CliError> {
    if std::env::var_os(CLIENT_KEY_ENV).is_none() {
        return Ok(());
    }
    let path = client_signing_key_path(app_root)?;
    let fingerprint = crate::person_key::public_of(&path)
        .map_err(|error| {
            refusal(
                format!(
                    "client_key_unreadable: the key {} selected by {CLIENT_KEY_ENV} cannot be \
                     read: {error:#}",
                    path.display()
                ),
                format!(
                    "point {CLIENT_KEY_ENV} at a readable key file, or unset it to act as the operator"
                ),
            )
        })?
        .fingerprint;
    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        refusal(
            format!(
                "operator_key_required: the node's signer registry cannot be read to check the \
                 selected key: {error}"
            ),
            crate::error::fix::NODE,
        )
    })?;
    operator_key_required(&fingerprint, &trust)
}

/// Check that a loaded key is an active operator signer under `trust`.
fn require_active_operator(
    key: &lillux::crypto::SigningKey,
    trust: &TrustStore,
) -> Result<(), CliError> {
    let fingerprint = lillux::signature::compute_fingerprint(&key.verifying_key());
    operator_key_required(&fingerprint, trust)
}

/// The fingerprint of the key this process acts with, read from the key file's
/// header (nothing is unlocked), after checking it is an active operator signer
/// of this node.
pub fn operator_fingerprint(app_root: &Path) -> Result<String, CliError> {
    let path = client_signing_key_path(app_root)?;
    let fingerprint = crate::person_key::public_of(&path)
        .map_err(|error| {
            refusal(
                format!(
                    "client_key_unreadable: the key {} cannot be read: {error:#}",
                    path.display()
                ),
                format!(
                    "check that {} is a key file you hold and can read, or point \
                     {CLIENT_KEY_ENV} at one",
                    path.display()
                ),
            )
        })?
        .fingerprint;
    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        refusal(
            format!(
                "operator_key_required: the node's signer registry cannot be read to check the \
                 signing key: {error}"
            ),
            "run `ryeos node doctor` to see why the signer registry cannot be read",
        )
    })?;
    operator_key_required(&fingerprint, &trust)?;
    Ok(fingerprint)
}

/// Load the key the operator's own CLI process signs items and bundles with.
///
/// The key is the one `RYEOS_CLIENT_KEY` selects, or the operator key under
/// `app_root` when nothing is selected, and it must be an active operator
/// signer of this node. Signing happens only in this process, which takes the
/// key from here and passes it down; no signing code reads a key path of its
/// own. This is defence in depth and does not hide a readable key file from a
/// process of the same OS user on a host that does not enclose its jobs.
///
/// One consent names `targets` and their count: the password typed at the
/// controlling terminal, or with none, `consent_count` equal to the number of
/// targets. The key is bound to that many signatures, each journalled before it
/// is made. The guard ends the consent when dropped, so keep it with the key.
pub fn load_operator_signing_key(
    app_root: &Path,
    targets: &[String],
    consent_count: Option<usize>,
) -> Result<
    (
        lillux::crypto::SigningKey,
        lillux::item_signing::ConsentGuard,
    ),
    CliError,
> {
    let path = client_signing_key_path(app_root)?;
    let unreadable = |error: anyhow::Error| {
        refusal(
            format!(
                "client_key_unreadable: the signing key {} cannot be loaded: {error:#}",
                path.display()
            ),
            format!(
                "check that the key file is readable, or unset {CLIENT_KEY_ENV} to sign with the \
                 operator key"
            ),
        )
    };
    let (key, consent) =
        crate::person_key::consented_item_signing_key(&path, targets, consent_count)
            .map_err(unreadable)?;
    let trust = TrustStore::load_node_registry(app_root).map_err(|error| {
        refusal(
            format!(
                "operator_key_required: the node's signer registry cannot be read to check the \
                 signing key: {error}"
            ),
            crate::error::fix::NODE,
        )
    })?;
    require_active_operator(&key, &trust)?;
    Ok((key, consent))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus};

    fn store(
        operator: &lillux::crypto::SigningKey,
        node: &lillux::crypto::SigningKey,
    ) -> TrustStore {
        let mut record = SignerRecord::new(
            &operator.verifying_key(),
            "operator",
            SignerRole::Operator,
            SignerScope::operator_default(),
            SignerStatus::Active,
        );
        record.event = "e".repeat(64);
        TrustStore::from_registry(node.verifying_key(), vec![record]).unwrap()
    }

    #[test]
    fn only_an_active_operator_signer_passes() {
        let node = lillux::crypto::SigningKey::from_bytes(&[1; 32]);
        let operator = lillux::crypto::SigningKey::from_bytes(&[2; 32]);
        let other = lillux::crypto::SigningKey::from_bytes(&[3; 32]);
        let trust = store(&operator, &node);
        let fp = |key: &lillux::crypto::SigningKey| {
            lillux::signature::compute_fingerprint(&key.verifying_key())
        };
        operator_key_required(&fp(&operator), &trust).unwrap();
        let refused = operator_key_required(&fp(&other), &trust)
            .unwrap_err()
            .to_string();
        assert!(refused.starts_with("operator_key_required"), "{refused}");
        assert!(refused.contains(&fp(&other)), "{refused}");
    }

    /// The engine's acting-operator key selection is a copy of the client
    /// transport's (the engine cannot depend on transport); this pins the two
    /// to the same answer on every kind of selection.
    #[test]
    fn the_engine_and_the_transport_select_a_key_the_same_way() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let node_state = root.path().join(".ryeos").join("node");
        std::fs::create_dir_all(&node_state).unwrap();
        let accepted = outside.path().join("accepted.pem");
        lillux::crypto::create_signing_key(&accepted).unwrap();
        let pem = std::fs::read(&accepted).unwrap();
        let group_readable = outside.path().join("group.pem");
        lillux::atomic_fs::atomic_write_with_mode(&group_readable, &pem, 0o640).unwrap();
        let inside = node_state.join("inside.pem");
        lillux::atomic_fs::atomic_write_with_mode(&inside, &pem, 0o600).unwrap();
        let missing = outside.path().join("missing.pem");
        let selections: Vec<(&str, Option<std::ffi::OsString>)> = vec![
            ("none", None),
            ("relative", Some("relative.pem".into())),
            ("missing", Some(missing.clone().into_os_string())),
            ("inside node state", Some(inside.clone().into_os_string())),
            (
                "group readable",
                Some(group_readable.clone().into_os_string()),
            ),
            ("accepted", Some(accepted.clone().into_os_string())),
        ];
        for (name, selected) in selections {
            let transport =
                ryeos_client_transport::signing::client_key_from(selected.as_deref(), root.path());
            let engine = ryeos_engine::trust::acting_operator_key_path_from(
                selected.as_deref(),
                root.path(),
            );
            assert_eq!(transport.is_ok(), engine.is_ok(), "{name}");
            if let (Ok(transport), Ok(engine)) = (transport, engine) {
                assert_eq!(transport, engine.path, "{name}");
            }
        }
    }

    #[test]
    fn a_signing_key_that_is_not_a_trusted_operator_signer_is_refused() {
        let node = lillux::crypto::SigningKey::from_bytes(&[1; 32]);
        let operator = lillux::crypto::SigningKey::from_bytes(&[2; 32]);
        let other = lillux::crypto::SigningKey::from_bytes(&[3; 32]);
        let trust = store(&operator, &node);
        require_active_operator(&operator, &trust).unwrap();
        let refused = require_active_operator(&other, &trust)
            .unwrap_err()
            .to_string();
        assert!(refused.starts_with("operator_key_required"), "{refused}");
    }
}
