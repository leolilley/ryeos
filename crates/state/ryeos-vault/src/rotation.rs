//! Offline rotation of the vault key.
//!
//! The vault key is the X25519 secret key that opens the sealed store of
//! operator secrets. Rotating it generates a new keypair and re-seals every
//! value to it. The steps, in order:
//!
//! 1. recover: any interrupted earlier rotation is finished or rolled back;
//! 2. stage the new keypair beside the live one, under deterministic names
//!    with explicit mode 0600 for the secret half;
//! 3. re-encrypt every value under the new key into a staged copy of the
//!    store; the live store is never written in this step;
//! 4. verify: the staged key is read back from disk, every staged value is
//!    decrypted under it and compared in memory with the plaintext read under
//!    the old key. A mismatch discards the staging and fails, with the old key
//!    and store untouched;
//! 5. activate: publish the rollback journal and backups, install the staged
//!    store, then the public key, then the secret key;
//! 6. clean up the journal, backups and staging.
//!
//! The commit point is the atomic replacement of the live secret key in step 5.
//! Until it happens the live key is the old key, and the live store is either
//! the old store or a store the old key cannot open, so recovery sees no
//! readable current pair and restores the old generation from the journal's
//! backups. After it, the live key and store are the new, verified pair, and
//! recovery only completes the cleanup. A stop before step 5 publishes its
//! journal leaves only staging files, which carry no authority and are
//! discarded by the next run.
//!
//! Running the rotation again after a stop therefore converges: a committed
//! rotation is finished and reported, anything else starts over. No value is
//! ever printed, logged or placed in an error or in the receipt.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::policy::MAX_VAULT_ENVELOPE_BYTES;
use crate::sealed::{
    MAX_VAULT_KEY_FILE_BYTES, cleanup_staged_rewrap_files, prepare_rewrap, read_bounded_file,
    read_sealed_secrets, recover_rewrap, rewrap_pending, with_store_lock, write_sealed_secrets,
};

/// The live files a rotation replaces.
#[derive(Debug, Clone)]
pub struct VaultPaths {
    pub secret_key: PathBuf,
    pub public_key: PathBuf,
    pub store: PathBuf,
}

impl VaultPaths {
    /// The default locations under one application root.
    pub fn for_app_root(app_root: &Path) -> Self {
        Self {
            secret_key: crate::paths::default_vault_secret_key_path(app_root),
            public_key: crate::paths::default_vault_public_key_path(app_root),
            store: crate::paths::default_sealed_store_path(app_root),
        }
    }

    fn staged(path: &Path) -> PathBuf {
        let extension = path
            .extension()
            .map(|extension| extension.to_string_lossy().into_owned())
            .unwrap_or_default();
        path.with_extension(format!("{extension}.new"))
    }

    fn backup(path: &Path) -> PathBuf {
        let extension = path
            .extension()
            .map(|extension| extension.to_string_lossy().into_owned())
            .unwrap_or_default();
        path.with_extension(format!("{extension}.rewrap-backup"))
    }

    fn staged_secret_key(&self) -> PathBuf {
        Self::staged(&self.secret_key)
    }

    fn staged_public_key(&self) -> PathBuf {
        Self::staged(&self.public_key)
    }

    fn staged_store(&self) -> PathBuf {
        Self::staged(&self.store)
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationStatus {
    /// A new key and store were installed by this run.
    Rotated,
    /// An earlier run had already committed; this run finished its cleanup
    /// and rotated nothing further.
    FinishedCommittedRotation,
}

/// The record of a rotation. It carries counts and public-key fingerprints
/// only: no value, name or key byte.
#[derive(Debug, Clone, Serialize)]
pub struct RotationReceipt {
    pub status: RotationStatus,
    /// How many values were re-encrypted under the new key; absent when an
    /// earlier run's commit was only finished.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_reencrypted: Option<usize>,
    /// Fingerprint of the public key of the key that was replaced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_fingerprint: Option<String>,
    /// Fingerprint of the public key now in force.
    pub new_fingerprint: String,
    /// Set when the rotation committed but cleanup is left for the next
    /// recovery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Rotate the vault key and re-seal the store. See the module documentation.
pub fn rotate(paths: &VaultPaths) -> Result<RotationReceipt> {
    rotate_with(paths, |_| Ok(()))
}

/// [`rotate`] with a seam after the staged store is written, before it is
/// verified.
fn rotate_with(
    paths: &VaultPaths,
    after_staged_store: impl FnOnce(&VaultPaths) -> Result<()>,
) -> Result<RotationReceipt> {
    with_store_lock(&paths.store, || {
        lillux::with_exclusive_file_lock(&paths.secret_key, || {
            rotate_locked(paths, after_staged_store)
        })
    })
}

fn rotate_locked(
    paths: &VaultPaths,
    after_staged_store: impl FnOnce(&VaultPaths) -> Result<()>,
) -> Result<RotationReceipt> {
    // A journal means an earlier run stopped inside its swap. The backup key
    // is the replaced key, so a changed live key afterwards means the swap
    // had committed.
    let interrupted_from = if rewrap_pending(&paths.store) {
        lillux::vault::read_secret_key(&VaultPaths::backup(&paths.secret_key))
            .ok()
            .map(|key| key.public_key().fingerprint())
    } else {
        None
    };
    recover_rewrap(&paths.secret_key, &paths.public_key, &paths.store)
        .context("recover an interrupted vault key rotation")?;

    let old_key = lillux::vault::read_secret_key(&paths.secret_key).with_context(|| {
        format!(
            "read the vault secret key {}; has `ryeos init` run on this node?",
            paths.secret_key.display()
        )
    })?;
    let old_fingerprint = old_key.public_key().fingerprint();
    if let Some(before) = interrupted_from {
        if before != old_fingerprint {
            return Ok(RotationReceipt {
                status: RotationStatus::FinishedCommittedRotation,
                values_reencrypted: None,
                old_fingerprint: Some(before),
                new_fingerprint: old_fingerprint,
                warning: None,
            });
        }
    }

    let store_present = paths.store.exists();
    let plaintext = read_sealed_secrets(&paths.store, &old_key)
        .context("read the vault store under the current key")?;

    let staged = stage(paths, &plaintext, store_present, after_staged_store);
    let new_fingerprint = match staged {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            cleanup_staged_rewrap_files(&paths.secret_key, &paths.public_key, &paths.store)
                .context("discard the staged vault key and store")?;
            return Err(error);
        }
    };

    prepare_rewrap(&paths.secret_key, &paths.public_key, &paths.store)
        .context("publish the vault key rotation journal")?;
    if let Err(error) = activate(paths, store_present) {
        // Recovery restores the old generation, or finishes the new one if
        // the commit had in fact happened.
        recover_rewrap(&paths.secret_key, &paths.public_key, &paths.store).context(
            "the vault key swap failed and recovery did not finish; run the rotation again",
        )?;
        let committed = lillux::vault::read_secret_key(&paths.secret_key)
            .map(|key| key.public_key().fingerprint() == new_fingerprint)
            .unwrap_or(false);
        if !committed {
            return Err(error.context("the vault key swap failed; the previous key is in force"));
        }
    }
    let warning = recover_rewrap(&paths.secret_key, &paths.public_key, &paths.store)
        .err()
        .map(|_| {
            "the rotation committed; removing the old key and store is left for the next vault open"
                .to_owned()
        });

    Ok(RotationReceipt {
        status: RotationStatus::Rotated,
        values_reencrypted: Some(plaintext.len()),
        old_fingerprint: Some(old_fingerprint),
        new_fingerprint,
        warning,
    })
}

/// Steps 2 to 4: stage the keypair and the store, then verify them. Returns
/// the staged key's fingerprint.
fn stage(
    paths: &VaultPaths,
    plaintext: &HashMap<String, String>,
    store_present: bool,
    after_staged_store: impl FnOnce(&VaultPaths) -> Result<()>,
) -> Result<String> {
    // Stale staging from a run that stopped before its journal is not
    // authoritative; clear it before writing a new generation.
    cleanup_staged_rewrap_files(&paths.secret_key, &paths.public_key, &paths.store)?;
    let fingerprint = stage_keypair(paths)?;
    if store_present {
        stage_store(paths, plaintext)?;
    }
    after_staged_store(paths)?;
    verify_staged(paths, plaintext, store_present, &fingerprint)?;
    Ok(fingerprint)
}

/// Step 2: a new keypair beside the live one. The secret half is written with
/// mode 0600 from creation.
fn stage_keypair(paths: &VaultPaths) -> Result<String> {
    let new_key = lillux::vault::VaultSecretKey::generate();
    let new_public = new_key.public_key();
    lillux::vault::write_secret_key(&paths.staged_secret_key(), &new_key)
        .context("stage the new vault secret key")?;
    lillux::vault::write_public_key(&paths.staged_public_key(), &new_public)
        .context("stage the new vault public key")?;
    Ok(new_public.fingerprint())
}

/// Step 3: every value sealed to the staged key, in a staged copy of the
/// store. The live store is not touched.
fn stage_store(paths: &VaultPaths, plaintext: &HashMap<String, String>) -> Result<()> {
    let staged_key = lillux::vault::read_secret_key(&paths.staged_secret_key())
        .context("read the staged vault secret key")?;
    write_sealed_secrets(&paths.staged_store(), &staged_key.public_key(), plaintext)
        .context("re-encrypt the vault store under the new key")
}

/// Step 4: the staged generation, read back from disk, holds exactly the
/// plaintext read under the old key. Nothing compared is ever printed.
fn verify_staged(
    paths: &VaultPaths,
    plaintext: &HashMap<String, String>,
    store_present: bool,
    expected_fingerprint: &str,
) -> Result<()> {
    let staged_key = lillux::vault::read_secret_key(&paths.staged_secret_key())
        .context("read the staged vault secret key")?;
    if staged_key.public_key().fingerprint() != expected_fingerprint {
        bail!("the staged vault key is not the key that was generated");
    }
    let staged_public = lillux::vault::read_public_key(&paths.staged_public_key())
        .context("read the staged vault public key")?;
    if staged_public.fingerprint() != expected_fingerprint {
        bail!("the staged vault public key does not match the staged secret key");
    }
    if !store_present {
        return Ok(());
    }
    let reread = read_sealed_secrets(&paths.staged_store(), &staged_key)
        .context("a staged vault value does not decrypt under the new key")?;
    if reread.len() != plaintext.len() {
        bail!(
            "the staged vault store holds {} values; the current store holds {}",
            reread.len(),
            plaintext.len()
        );
    }
    for (name, value) in plaintext {
        match reread.get(name) {
            Some(staged) if staged == value => {}
            _ => bail!("a staged vault value differs from the value under the current key"),
        }
    }
    Ok(())
}

/// Step 5: install the staged generation. The store goes first, the public
/// key second and the secret key last, which is the commit point.
fn activate(paths: &VaultPaths, store_present: bool) -> Result<()> {
    if store_present {
        let bytes = read_bounded_file(
            &paths.staged_store(),
            MAX_VAULT_ENVELOPE_BYTES,
            "staged sealed envelope",
        )?;
        lillux::atomic_write_private(&paths.store, &bytes)
            .map_err(|error| anyhow!("install the staged vault store: {error:#}"))?;
    }
    let public = read_bounded_file(
        &paths.staged_public_key(),
        MAX_VAULT_KEY_FILE_BYTES,
        "staged vault public key",
    )?;
    lillux::atomic_write_with_mode(&paths.public_key, &public, 0o644)
        .map_err(|error| anyhow!("install the staged vault public key: {error:#}"))?;
    let secret = zeroize::Zeroizing::new(read_bounded_file(
        &paths.staged_secret_key(),
        MAX_VAULT_KEY_FILE_BYTES,
        "staged vault secret key",
    )?);
    lillux::atomic_write_with_mode(&paths.secret_key, &secret, 0o600)
        .map_err(|error| anyhow!("install the staged vault secret key: {error:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: [(&str, &str); 3] = [
        ("API_TOKEN", "plain-secret-value-one"),
        ("DB_PASSWORD", "p@ss word \"quoted\" two"),
        ("WEBHOOK_SIGNING", "plain-secret-value-three"),
    ];

    struct Fixture {
        _dir: tempfile::TempDir,
        paths: VaultPaths,
        old_fingerprint: String,
    }

    fn plaintext() -> HashMap<String, String> {
        SECRETS
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn fixture() -> Fixture {
        let dir = tempfile::TempDir::new().unwrap();
        let paths = VaultPaths::for_app_root(dir.path());
        std::fs::create_dir_all(paths.secret_key.parent().unwrap()).unwrap();
        let key = lillux::vault::VaultSecretKey::generate();
        lillux::vault::write_secret_key(&paths.secret_key, &key).unwrap();
        lillux::vault::write_public_key(&paths.public_key, &key.public_key()).unwrap();
        write_sealed_secrets(&paths.store, &key.public_key(), &plaintext()).unwrap();
        Fixture {
            _dir: dir,
            paths,
            old_fingerprint: key.public_key().fingerprint(),
        }
    }

    fn fingerprint_in_force(paths: &VaultPaths) -> String {
        lillux::vault::read_secret_key(&paths.secret_key)
            .unwrap()
            .public_key()
            .fingerprint()
    }

    /// The key in force opens the store, which holds every original value,
    /// and no staging, backup or journal is left behind.
    fn assert_settled(paths: &VaultPaths) {
        let key = lillux::vault::read_secret_key(&paths.secret_key).unwrap();
        assert_eq!(
            read_sealed_secrets(&paths.store, &key).unwrap(),
            plaintext()
        );
        let public = lillux::vault::read_public_key(&paths.public_key).unwrap();
        assert_eq!(public.fingerprint(), key.public_key().fingerprint());
        assert!(!rewrap_pending(&paths.store));
        for path in [
            paths.staged_secret_key(),
            paths.staged_public_key(),
            paths.staged_store(),
            VaultPaths::backup(&paths.secret_key),
            VaultPaths::backup(&paths.public_key),
            VaultPaths::backup(&paths.store),
        ] {
            assert!(!path.exists(), "{} was left behind", path.display());
        }
        assert_eq!(
            lillux::permission_mode_for_test(&paths.secret_key).unwrap(),
            0o600
        );
    }

    #[test]
    fn rotation_replaces_the_key_and_keeps_every_value() {
        let fx = fixture();
        let receipt = rotate(&fx.paths).unwrap();
        assert_eq!(receipt.status, RotationStatus::Rotated);
        assert_eq!(receipt.values_reencrypted, Some(3));
        assert_ne!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        assert_eq!(receipt.new_fingerprint, fingerprint_in_force(&fx.paths));
        assert_settled(&fx.paths);
    }

    #[test]
    fn a_node_with_no_store_rotates_only_the_key() {
        let fx = fixture();
        std::fs::remove_file(&fx.paths.store).unwrap();
        let receipt = rotate(&fx.paths).unwrap();
        assert_eq!(receipt.values_reencrypted, Some(0));
        assert_ne!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        assert!(!fx.paths.store.exists());
    }

    /// Stopped after staging the key: the rerun discards the staging and
    /// rotates once.
    #[test]
    fn a_stop_after_staging_the_key_converges() {
        let fx = fixture();
        stage_keypair(&fx.paths).unwrap();
        assert_eq!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        let receipt = rotate(&fx.paths).unwrap();
        assert_eq!(receipt.status, RotationStatus::Rotated);
        assert_ne!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        assert_settled(&fx.paths);
    }

    /// Stopped while re-encrypting: a torn staged store sits beside a staged
    /// key, and the live generation is untouched until the rerun replaces it.
    #[test]
    fn a_stop_during_re_encryption_converges() {
        let fx = fixture();
        stage_keypair(&fx.paths).unwrap();
        let live_store = std::fs::read(&fx.paths.store).unwrap();
        std::fs::write(fx.paths.staged_store(), b"vault_pubkey_fingerprint = \"tor").unwrap();
        assert_eq!(std::fs::read(&fx.paths.store).unwrap(), live_store);
        assert_eq!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        rotate(&fx.paths).unwrap();
        assert_ne!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        assert_settled(&fx.paths);
    }

    /// Stopped after verification, before the swap began.
    #[test]
    fn a_stop_after_verification_before_the_swap_converges() {
        let fx = fixture();
        let fingerprint = stage_keypair(&fx.paths).unwrap();
        stage_store(&fx.paths, &plaintext()).unwrap();
        verify_staged(&fx.paths, &plaintext(), true, &fingerprint).unwrap();
        assert_eq!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        rotate(&fx.paths).unwrap();
        assert_ne!(fingerprint_in_force(&fx.paths), fx.old_fingerprint);
        assert_settled(&fx.paths);
    }

    /// Stopped inside the swap, after the store was installed and before the
    /// key was: the previous key is in force and the rerun starts again.
    #[test]
    fn a_stop_inside_the_swap_before_the_commit_keeps_the_old_key() {
        let fx = fixture();
        let fingerprint = stage_keypair(&fx.paths).unwrap();
        stage_store(&fx.paths, &plaintext()).unwrap();
        verify_staged(&fx.paths, &plaintext(), true, &fingerprint).unwrap();
        prepare_rewrap(&fx.paths.secret_key, &fx.paths.public_key, &fx.paths.store).unwrap();
        let staged = std::fs::read(fx.paths.staged_store()).unwrap();
        lillux::atomic_write_private(&fx.paths.store, &staged).unwrap();
        let receipt = rotate(&fx.paths).unwrap();
        assert_eq!(receipt.status, RotationStatus::Rotated);
        assert_ne!(
            receipt.old_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(
            receipt.old_fingerprint.as_deref(),
            Some(fx.old_fingerprint.as_str())
        );
        assert_settled(&fx.paths);
    }

    /// Stopped after the commit and before cleanup: the rerun finishes the
    /// committed swap and does not rotate a second time.
    #[test]
    fn a_stop_after_the_commit_before_cleanup_is_finished_by_the_rerun() {
        let fx = fixture();
        let fingerprint = stage_keypair(&fx.paths).unwrap();
        stage_store(&fx.paths, &plaintext()).unwrap();
        verify_staged(&fx.paths, &plaintext(), true, &fingerprint).unwrap();
        prepare_rewrap(&fx.paths.secret_key, &fx.paths.public_key, &fx.paths.store).unwrap();
        activate(&fx.paths, true).unwrap();
        assert!(rewrap_pending(&fx.paths.store));
        let receipt = rotate(&fx.paths).unwrap();
        assert_eq!(receipt.status, RotationStatus::FinishedCommittedRotation);
        assert_eq!(receipt.new_fingerprint, fingerprint);
        assert_eq!(fingerprint_in_force(&fx.paths), fingerprint);
        assert_settled(&fx.paths);
    }

    /// A value that does not survive re-encryption aborts the rotation: the
    /// old key and store are byte-for-byte untouched and nothing is staged.
    #[test]
    fn a_value_that_fails_verification_aborts_with_the_old_generation_untouched() {
        let fx = fixture();
        let key_before = std::fs::read(&fx.paths.secret_key).unwrap();
        let store_before = std::fs::read(&fx.paths.store).unwrap();
        let error = rotate_with(&fx.paths, |paths| {
            let staged_key = lillux::vault::read_secret_key(&paths.staged_secret_key())?;
            let mut altered = plaintext();
            altered.insert("API_TOKEN".to_owned(), "tampered".to_owned());
            write_sealed_secrets(&paths.staged_store(), &staged_key.public_key(), &altered)
        })
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("differs"), "{text}");
        for (_, value) in SECRETS {
            assert!(!text.contains(value), "{text}");
        }
        assert!(!text.contains("tampered"), "{text}");
        assert_eq!(std::fs::read(&fx.paths.secret_key).unwrap(), key_before);
        assert_eq!(std::fs::read(&fx.paths.store).unwrap(), store_before);
        assert!(!fx.paths.staged_secret_key().exists());
        assert!(!fx.paths.staged_store().exists());
        assert!(!rewrap_pending(&fx.paths.store));
    }

    #[test]
    fn the_receipt_carries_no_secret_material() {
        let fx = fixture();
        let receipt = rotate(&fx.paths).unwrap();
        let text = toml::to_string(&receipt).unwrap();
        for (name, value) in SECRETS {
            assert!(!text.contains(value), "{text}");
            assert!(!text.contains(name), "{text}");
        }
        let secret = std::fs::read_to_string(&fx.paths.secret_key).unwrap();
        assert!(!text.contains(secret.trim()), "{text}");
    }
}
