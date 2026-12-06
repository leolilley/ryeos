//! The official publisher key the binary pins for release manifests.
//!
//! The shell verifiers (`prepare-aur.sh`, `ryeos-install.sh`) hold an inline
//! copy of this key. A unit test holds the constant to the official
//! fingerprint, and `test-prepare-aur.sh` holds the shell copy to the constant.

use lillux::crypto::PublicKey;

use super::{PinnedKey, SignerStanding};

/// The official publisher public key, `ed25519:<base64 of the 32 raw bytes>`.
pub const OFFICIAL_PUBLIC_KEY: &str = "ed25519:52ibSX/VklcQK5eGaC10ELQ18hsWgUQtO/tKzeYlNgM=";

/// The key set a release binary pins: the official key, active.
pub fn official_pinned_keys() -> Vec<PinnedKey> {
    let key = PublicKey::parse(OFFICIAL_PUBLIC_KEY)
        .expect("the compiled official public key is a valid ed25519 key");
    vec![PinnedKey {
        key,
        standing: SignerStanding::Active,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_compiled_key_has_the_official_fingerprint() {
        let pinned = official_pinned_keys();
        assert_eq!(pinned.len(), 1);
        assert_eq!(
            pinned[0].key.fingerprint().to_hex(),
            ryeos_engine::authority::trust::OFFICIAL_PUBLISHER_FINGERPRINTS[0]
        );
    }
}
