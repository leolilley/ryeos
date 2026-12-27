//! A second first holder's top-up on a node whose operator key was supplied
//! at its first run and is not kept on its volume.
//!
//! The top-up is the holder's own signed and confirmed statement and needs no
//! operator key, so on such a node the run does that top-up and nothing else:
//! the rest of an init (bundles, profile, completion) is the operator key's,
//! and the report says so.

use std::path::Path;

use anyhow::{Context as _, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::trust::compute_fingerprint;
use ryeos_node_runtime::state_lock::HeldStateLock;

use super::{InitOptions, InitReport, OFFICIAL_PUBLISHER_FP, first_holder_top_up};

/// Lists, or with the confirming digest applies, the top-up of
/// `holder_key`'s grant. Without the digest it writes nothing; with it, only
/// that holder's grant and the authority log change. No key is created and
/// the node's operator key is never read.
pub(super) fn run(
    opts: &InitOptions,
    held: &dyn HeldStateLock,
    holder_key: &Ed25519SigningKey,
    confirm: Option<&str>,
) -> Result<InitReport> {
    let root = ryeos_engine::roots::RuntimeRoot::new(opts.app_root.clone());
    let node_key = super::load_node_signing_key(&opts.app_root)
        .context("load the node key to sign the top-up's log entry")?;
    // Everything the report needs is read before the top-up writes, so a
    // failed read refuses the run with nothing changed, never after a grant
    // and the log already moved.
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&opts.app_root)?;
    let authoring_key_path = root.authoring_signing_key_path();
    let authoring = lillux::crypto::load_signing_key(&authoring_key_path)
        .with_context(|| format!("authoring key at {}", authoring_key_path.display()))?;
    let vault_public = lillux::vault::read_public_key(
        &opts
            .app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("vault")
            .join("public_key.pem"),
    )
    .context("read the node's vault public key")?;
    let substrate_identity = super::load_substrate_identity_record(&opts.app_root)?;
    let first_holder_scope_additions =
        first_holder_top_up::run(&opts.app_root, held, &node_key, holder_key, confirm)?;
    Ok(InitReport {
        app_root: opts.app_root.clone(),
        user_key_fingerprint: operator.fingerprint().to_owned(),
        operator_key: "supplied",
        node_key_fingerprint: compute_fingerprint(&node_key.public_key()),
        authoring_key_fingerprint: compute_fingerprint(&authoring.public_key()),
        official_publisher_pinned: OFFICIAL_PUBLISHER_FP.to_string(),
        vault_pubkey_fingerprint: vault_public.fingerprint(),
        bundles_installed: Vec::new(),
        node_profile: opts.node_profile.clone(),
        host_class: opts.host_class.clone(),
        substrate_identity,
        substrate_image_replacement: None,
        offline_limits_replacement: None,
        capacity_amendment: None,
        invalidated_bindings: Vec::new(),
        first_holder_scope_additions,
        next_steps: vec![
            "this run changed only the first holder's own grant: installing bundles or \
             changing the profile needs this node's operator key; run init with \
             --operator-key <path> --operator-custody <file|hardware_store>"
                .to_owned(),
        ],
    })
}

/// Whether the node records an operator whose key is not on its volume: its
/// key was supplied at its first run and is held off the node. A key on the
/// volume that is not the recorded operator's is refused, typed.
pub(super) fn operator_key_off_volume(app_root: &Path, key_path: &Path) -> Result<bool> {
    super::refuse_stray_volume_operator_key(app_root, key_path)?;
    if super::recorded_operator_fingerprint(app_root)?.is_none() {
        return Ok(false);
    }
    match std::fs::symlink_metadata(key_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).with_context(|| format!("inspect key {}", key_path.display())),
        Ok(_) => Ok(false),
    }
}
