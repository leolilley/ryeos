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

    /// The shell verifiers hold the key inline as SPKI PEM and the official
    /// fingerprint as text; both must be the compiled ones.
    #[test]
    fn the_shell_verifier_holds_the_compiled_key_and_fingerprint() {
        use base64::Engine as _;
        let script = include_str!(
            "../../../../../.ryeos/tools/ryeos/development/release-manifest/lib/release-manifest-verify.sh"
        );
        let raw = pinned_raw();
        // The fixed ASN.1 prefix of an Ed25519 SubjectPublicKeyInfo.
        let mut der = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        der.extend_from_slice(&raw);
        let pem_body = base64::engine::general_purpose::STANDARD.encode(der);
        assert!(
            script.contains(&format!(
                "-----BEGIN PUBLIC KEY-----\n{pem_body}\n-----END PUBLIC KEY-----"
            )),
            ".ryeos/tools/ryeos/development/release-manifest/lib/release-manifest-verify.sh does not hold the compiled official key"
        );
        assert!(script.contains(&format!(
            "_RYEOS_OFFICIAL_PUBLISHER_FP={}",
            ryeos_engine::authority::trust::OFFICIAL_PUBLISHER_FINGERPRINTS[0]
        )));
    }

    fn pinned_raw() -> Vec<u8> {
        official_pinned_keys()[0].key.raw_bytes().to_vec()
    }
}
