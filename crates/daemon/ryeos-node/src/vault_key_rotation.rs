//! The effect of the `node.vault-key.rotate` offline operation.
//!
//! The vault key encrypts the node's stored vault values. Rotating it on a
//! stopped node stages a new key and a re-encrypted copy of the store,
//! verifies every staged value against the plaintext read under the old key,
//! and only then swaps both in; `ryeos_vault::rotation` documents the order
//! and the commit point. The receipt carries a count and public-key
//! fingerprints, never a value, a name or a key byte.

use std::path::Path;

use anyhow::Result;
use ryeos_vault::rotation::{VaultPaths, rotate};
use serde_json::Value;

/// Rotate the vault key under `app_root` and describe the outcome.
pub fn rotate_vault_key(app_root: &Path) -> Result<Value> {
    let receipt = rotate(&VaultPaths::for_app_root(app_root))?;
    Ok(serde_json::to_value(receipt)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_receipt_counts_values_and_holds_no_secret_material() {
        let dir = tempfile::TempDir::new().unwrap();
        let paths = VaultPaths::for_app_root(dir.path());
        std::fs::create_dir_all(paths.secret_key.parent().unwrap()).unwrap();
        let key = lillux::vault::VaultSecretKey::generate();
        lillux::vault::write_secret_key(&paths.secret_key, &key).unwrap();
        lillux::vault::write_public_key(&paths.public_key, &key.public_key()).unwrap();
        let secrets: HashMap<String, String> = [
            ("PROVIDER_API_TOKEN", "tok-9f31c0de-not-for-receipts"),
            ("DEPLOY_PASSPHRASE", "correct horse battery staple"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
        ryeos_vault::sealed::write_sealed_secrets(&paths.store, &key.public_key(), &secrets)
            .unwrap();

        let receipt = rotate_vault_key(dir.path()).unwrap();
        assert_eq!(receipt["status"], "rotated");
        assert_eq!(receipt["values_reencrypted"], 2);
        let text = receipt.to_string();
        for (name, value) in &secrets {
            assert!(!text.contains(value), "{text}");
            assert!(!text.contains(name), "{text}");
        }
        let in_force = lillux::vault::read_secret_key(&paths.secret_key).unwrap();
        assert_eq!(
            ryeos_vault::sealed::read_sealed_secrets(&paths.store, &in_force).unwrap(),
            secrets
        );
    }
}
