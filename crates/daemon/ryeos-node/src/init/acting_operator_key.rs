//! The key a stopped-node bundle install or removal acts with, read as
//! `ryeos init` reads the operator's key.
//!
//! A change to the node's bundle registrations reseals the init completion,
//! and that record names who made the change. So a stopped-node install or
//! removal signs it with the acting holder's own key, judged on this node for
//! the operation that covers the change, never with the node key alone. The
//! key is the one given with `--operator-key` (an absolute, owner-only file
//! off the node's volume, as init takes it), or else the operator key on the
//! node's volume. A node whose operator key was supplied at its first run has
//! none on its volume, and a call without `--operator-key` is refused before
//! anything is written, as init refuses it.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use zeroize::Zeroizing;

use super::SuppliedOperatorKey;

/// The acting operator's signing key: the one at `supplied`, or the operator
/// key on the node's volume. A key that cannot be found, read or parsed is an
/// error naming its path.
pub fn load_acting_operator_key(
    app_root: &Path,
    supplied: Option<&Path>,
) -> Result<Ed25519SigningKey> {
    let volume_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path();
    match supplied {
        Some(path) => {
            let supplied = SuppliedOperatorKey::read(path, app_root)?;
            super::refuse_stray_volume_operator_key(app_root, &volume_path)?;
            super::require_no_other_volume_operator_key(&volume_path, &supplied)?;
            Ok(supplied.key)
        }
        None => {
            super::require_operator_key_a_keyless_init_may_use(app_root, &volume_path)?;
            let pem = Zeroizing::new(String::from_utf8(
                lillux::read_regular_file_bounded_no_follow(&volume_path, 32 * 1024)
                    .with_context(|| format!("read the operator key {}", volume_path.display()))?,
            )?);
            Ed25519SigningKey::from_pkcs8_pem(pem.as_str())
                .with_context(|| format!("parse the operator key {}", volume_path.display()))
        }
    }
}

/// Judge `key` on this node for `operation` and check that it is the
/// installer the change was judged as: the principal the stopped-node call
/// runs as. A key of another principal is refused
/// (`acting_key_not_installer`), and a key whose grant lacks the operation is
/// refused as `judge_key` refuses it. Both before anything is written.
pub fn judge_acting_key<'a>(
    app_root: &Path,
    key: &'a Ed25519SigningKey,
    operation: &str,
    installer: &ryeos_node_runtime::grant_body::PrincipalId,
) -> Result<crate::apply_authority::JudgedKey<'a>> {
    let fingerprint = ryeos_engine::trust::compute_fingerprint(&key.public_key());
    let trust = ryeos_engine::trust::TrustStore::load_node_registry(app_root)
        .context("load the node signer registry to name the acting key's principal")?;
    let acting = ryeos_node_runtime::identity::identity_of_key(&trust, &fingerprint)
        .with_context(|| format!("name the principal of the acting key {fingerprint}"))?;
    anyhow::ensure!(
        &acting == installer,
        "acting_key_not_installer: the key {fingerprint} is {acting}, but this change runs as \
         {installer}; give the key of the holder the call runs as (--operator-key)"
    );
    crate::apply_authority::judge_key(app_root, key, operation)
}
