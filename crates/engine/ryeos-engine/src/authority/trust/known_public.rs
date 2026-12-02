//! Keys whose private half is published, and the refusal of a mixed node.
//!
//! The repository's development publisher key is public by design: anyone can
//! sign with it. A node that is signed and installed entirely under it (a
//! rehearsal) is honest about that. A node whose profile or installed bundles
//! verify under some other key, and which still trusts a known-public key, is
//! mixed: anything signed with the public key would load beside the official
//! set. That combination is refused, in one place, wherever trust is read.

use super::registry::SignerStatus;

/// Fingerprints of keys whose private half is published: the repository's
/// development publisher key (`.dev-keys/PUBLISHER_DEV.pem`).
pub const KNOWN_PUBLIC_FINGERPRINTS: &[&str] =
    &["741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea"];

/// Whether a retired known-public key may stay in a mixed node, so that the
/// in-place move off the development key can finish by revoking it. That is
/// safe only in a build that refuses every new registration under a retired
/// signer (`trust_signer_retired`); until then a retired known-public key is
/// refused like an active one.
pub const RETIRED_KNOWN_PUBLIC_ADMITTED: bool = false;

/// Refusal code, stable for tests, doctor and operators.
pub const KNOWN_PUBLIC_TRUST_REFUSED_CODE: &str = "known_public_trust_in_mixed_node";

/// Whether the key with this fingerprint has a published private half.
pub fn is_known_public(fingerprint: &str) -> bool {
    KNOWN_PUBLIC_FINGERPRINTS.contains(&fingerprint)
}

/// A known-public key the node trusts, beside a profile or bundle that
/// verifies under a key that is not known-public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPublicTrustRefused {
    /// The known-public key still trusted.
    pub fingerprint: String,
    /// Its standing in the node's registry (`active` at init).
    pub status: SignerStatus,
    /// A signer, not known-public, that verifies the profile or a bundle.
    pub other_signer: String,
}

impl KnownPublicTrustRefused {
    pub fn code(&self) -> &'static str {
        KNOWN_PUBLIC_TRUST_REFUSED_CODE
    }
}

impl std::fmt::Display for KnownPublicTrustRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: this node trusts the known-public key {} ({}) while its profile or an installed \
             bundle verifies under {}; anything signed with the public key would load beside \
             the official set. Initialise without the development trust file, or \
             retire and revoke the key on a node that holds only official-signed bundles",
            self.code(),
            self.fingerprint,
            self.status.as_str(),
            self.other_signer
        )
    }
}

impl std::error::Error for KnownPublicTrustRefused {}

/// Judge one node. `held` is every signer the node trusts, with its standing;
/// `verifying` is the fingerprints that verify the node profile and each
/// installed bundle. A node whose verifying keys are all known-public (or
/// that has none) is a rehearsal and passes. Revoked keys verify nothing and
/// pass.
pub fn judge_mixed_node<'a>(
    held: impl IntoIterator<Item = (&'a str, SignerStatus)>,
    verifying: impl IntoIterator<Item = &'a str>,
) -> Result<(), KnownPublicTrustRefused> {
    judge_mixed_node_with(RETIRED_KNOWN_PUBLIC_ADMITTED, held, verifying)
}

/// [`judge_mixed_node`] with the retired-key admission stated, so both
/// builds' behaviour is tested.
pub fn judge_mixed_node_with<'a>(
    retired_admitted: bool,
    held: impl IntoIterator<Item = (&'a str, SignerStatus)>,
    verifying: impl IntoIterator<Item = &'a str>,
) -> Result<(), KnownPublicTrustRefused> {
    let Some(other_signer) = verifying
        .into_iter()
        .find(|fingerprint| !is_known_public(fingerprint))
    else {
        return Ok(());
    };
    for (fingerprint, status) in held {
        if !is_known_public(fingerprint) {
            continue;
        }
        let refused = match status {
            SignerStatus::Active => true,
            SignerStatus::Retired => !retired_admitted,
            SignerStatus::Revoked => false,
        };
        if refused {
            return Err(KnownPublicTrustRefused {
                fingerprint: fingerprint.to_owned(),
                status,
                other_signer: other_signer.to_owned(),
            });
        }
    }
    Ok(())
}

/// Known-public keys a node still holds as retired, for doctor's warning
/// that the move off the development key is unfinished.
pub fn retired_known_public<'a>(
    held: impl IntoIterator<Item = (&'a str, SignerStatus)>,
) -> Vec<&'a str> {
    held.into_iter()
        .filter(|(fingerprint, status)| {
            is_known_public(fingerprint) && *status == SignerStatus::Retired
        })
        .map(|(fingerprint, _)| fingerprint)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = "741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea";
    const OFFICIAL: &str = "c9d7301f00000000000000000000000000000000000000000000000000000000";

    #[test]
    fn the_constant_is_each_shipped_development_key_fingerprint() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let trust = std::fs::read_to_string(root.join(".dev-keys/PUBLISHER_DEV_TRUST.toml"))
            .expect("shipped development trust file");
        let doc = crate::trust::PublisherTrustDoc::parse(&trust).expect("trust file parses");
        let from_public_key = crate::trust::compute_fingerprint(
            &doc.decode_verifying_key().expect("public key decodes"),
        );
        assert_eq!(from_public_key, doc.fingerprint);
        assert!(KNOWN_PUBLIC_FINGERPRINTS.contains(&from_public_key.as_str()));

        let signing = lillux::crypto::load_signing_key(
            &root
                .join(".dev-keys/PUBLISHER_DEV.pem")
                .canonicalize()
                .expect("shipped development private key path"),
        )
        .expect("shipped development private key");
        let from_private_key = crate::trust::compute_fingerprint(&signing.verifying_key());
        assert_eq!(from_private_key, from_public_key);
        assert_eq!(
            KNOWN_PUBLIC_FINGERPRINTS.len(),
            1,
            "every shipped key under .dev-keys is listed, and this test derives each"
        );
    }

    #[test]
    fn a_pure_development_node_passes_active_or_retired() {
        for status in [SignerStatus::Active, SignerStatus::Retired] {
            assert!(judge_mixed_node_with(false, [(DEV, status)], [DEV]).is_ok());
        }
        assert!(judge_mixed_node_with(false, [(DEV, SignerStatus::Active)], []).is_ok());
    }

    #[test]
    fn an_active_known_public_key_beside_an_official_signer_is_refused() {
        let refused = judge_mixed_node_with(
            false,
            [
                (OFFICIAL, SignerStatus::Active),
                (DEV, SignerStatus::Active),
            ],
            [OFFICIAL],
        )
        .unwrap_err();
        assert_eq!(refused.code(), KNOWN_PUBLIC_TRUST_REFUSED_CODE);
        assert_eq!(refused.fingerprint, DEV);
        assert_eq!(refused.other_signer, OFFICIAL);
        assert!(
            refused
                .to_string()
                .contains(KNOWN_PUBLIC_TRUST_REFUSED_CODE)
        );
    }

    #[test]
    fn one_official_verifier_among_development_ones_makes_the_node_mixed() {
        assert!(
            judge_mixed_node_with(false, [(DEV, SignerStatus::Active)], [DEV, OFFICIAL, DEV])
                .is_err()
        );
    }

    #[test]
    fn a_retired_known_public_key_is_refused_unless_the_build_admits_it() {
        let held = [
            (OFFICIAL, SignerStatus::Active),
            (DEV, SignerStatus::Retired),
        ];
        assert!(judge_mixed_node_with(false, held, [OFFICIAL]).is_err());
        assert!(judge_mixed_node_with(true, held, [OFFICIAL]).is_ok());
        assert_eq!(retired_known_public(held), vec![DEV]);
    }

    #[test]
    fn a_revoked_known_public_key_passes() {
        assert!(
            judge_mixed_node_with(
                false,
                [
                    (OFFICIAL, SignerStatus::Active),
                    (DEV, SignerStatus::Revoked)
                ],
                [OFFICIAL]
            )
            .is_ok()
        );
    }

    #[test]
    fn the_shipped_build_does_not_yet_admit_a_retired_known_public_key() {
        const {
            assert!(
                !RETIRED_KNOWN_PUBLIC_ADMITTED,
                "flip only with a refusal of every new registration under a retired signer"
            )
        };
    }
}
