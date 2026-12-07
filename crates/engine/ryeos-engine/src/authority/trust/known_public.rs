//! Keys whose private half is published, the official publisher keys, and the
//! refusal of a mixed node.
//!
//! The repository's development publisher key is public by design: anyone can
//! sign with it. A node that trusts it beside a profile or an installed bundle
//! verifying under an official publisher key is mixed: anything signed with
//! the public key would load beside the official set. That combination is
//! refused, in one place, wherever trust is read. A development node whose
//! other bundles are signed by third-party or the developer's own keys is not
//! mixed in this sense; doctor tells its operator that anything signed with
//! the public key loads beside them.

use super::registry::SignerStatus;

/// Fingerprints of keys whose private half is published: the repository's
/// development publisher key (`.dev-keys/PUBLISHER_DEV.pem`).
pub const KNOWN_PUBLIC_FINGERPRINTS: &[&str] =
    &["741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea"];

/// Fingerprints of the official publisher keys, current and retired. `ryeos
/// init` pins the current one; a rotation adds the new key here and keeps the
/// old one, so a bundle signed before the rotation still counts as official.
pub const OFFICIAL_PUBLISHER_FINGERPRINTS: &[&str] =
    &["c9d7301fba468b669d91a6000e9b6a4158c0e615dea4fe1f99906b8c9214bc28"];

/// Whether a retired known-public key may stay in a mixed node, so that the
/// in-place move off the development key can finish by revoking it. That is
/// safe because this build refuses every new registration under a retired
/// signer (`trust_signer_retired`) and a retired key verifies only what the
/// node held when it was retired.
pub const RETIRED_KNOWN_PUBLIC_ADMITTED: bool = true;

/// Refusal code, stable for tests, doctor and operators.
pub const KNOWN_PUBLIC_TRUST_REFUSED_CODE: &str = "known_public_trust_in_mixed_node";

/// Whether the key with this fingerprint has a published private half.
pub fn is_known_public(fingerprint: &str) -> bool {
    KNOWN_PUBLIC_FINGERPRINTS.contains(&fingerprint)
}

/// Whether the key with this fingerprint is an official publisher key.
pub fn is_official(fingerprint: &str) -> bool {
    OFFICIAL_PUBLISHER_FINGERPRINTS.contains(&fingerprint) || test_official::contains(fingerprint)
}

/// Tests cannot sign with an official key, so a test may mark one of its own
/// keys as official on the current thread. This only adds official keys: it can
/// make the judgment refuse more, never less.
#[cfg(any(test, feature = "test-support"))]
mod test_official {
    use std::cell::RefCell;

    thread_local! {
        static ADDED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn contains(fingerprint: &str) -> bool {
        ADDED.with(|added| added.borrow().iter().any(|f| f == fingerprint))
    }

    /// Keeps `fingerprint` official on this thread until dropped.
    pub struct TreatedAsOfficial(String);

    impl Drop for TreatedAsOfficial {
        fn drop(&mut self) {
            ADDED.with(|added| added.borrow_mut().retain(|f| f != &self.0));
        }
    }

    pub fn treat_as_official(fingerprint: &str) -> TreatedAsOfficial {
        ADDED.with(|added| added.borrow_mut().push(fingerprint.to_owned()));
        TreatedAsOfficial(fingerprint.to_owned())
    }
}

#[cfg(not(any(test, feature = "test-support")))]
mod test_official {
    pub(super) fn contains(_fingerprint: &str) -> bool {
        false
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use test_official::{TreatedAsOfficial, treat_as_official};

/// A known-public key the node trusts, beside a profile or bundle that
/// verifies under an official publisher key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPublicTrustRefused {
    /// The known-public key still trusted.
    pub fingerprint: String,
    /// Its standing in the node's registry (`active` at init).
    pub status: SignerStatus,
    /// The official key that verifies the profile or a bundle.
    pub official_signer: String,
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
             bundle verifies under the official publisher key {}; anything signed with the \
             public key would load beside the official set. Initialise without the development \
             trust file, or retire and revoke the key on a node that holds only official-signed \
             bundles",
            self.code(),
            self.fingerprint,
            self.status.as_str(),
            self.official_signer
        )
    }
}

impl std::error::Error for KnownPublicTrustRefused {}

/// Refusal code when a node holds a known-public key and the signers of its
/// profile or bundles cannot all be read, so the mixed-node judgment cannot be
/// made.
pub const KNOWN_PUBLIC_TRUST_UNJUDGEABLE_CODE: &str = "known_public_trust_unjudgeable";

/// A node that holds a known-public key and whose profile or bundle signers
/// cannot all be read: refused, because an unread official signer would
/// otherwise pass the judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPublicTrustUnjudgeable {
    pub reason: String,
}

impl KnownPublicTrustUnjudgeable {
    pub fn code(&self) -> &'static str {
        KNOWN_PUBLIC_TRUST_UNJUDGEABLE_CODE
    }
}

impl std::fmt::Display for KnownPublicTrustUnjudgeable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: this node trusts a known-public key, and the signer of its profile or of an \
             installed bundle cannot be read ({}), so whether it is mixed cannot be judged. \
             Repair or remove the unreadable bundle, or initialise without the development \
             trust file",
            self.code(),
            self.reason
        )
    }
}

impl std::error::Error for KnownPublicTrustUnjudgeable {}

/// Judge one node. `held` is every signer the node trusts, with its standing;
/// `verifying` is the fingerprints that verify the node profile and each
/// installed bundle. A node none of whose verifying keys is official passes:
/// a rehearsal, or a development node with third-party bundles. Revoked keys
/// verify nothing and pass.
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
    let Some(official_signer) = verifying
        .into_iter()
        .find(|fingerprint| is_official(fingerprint))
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
                official_signer: official_signer.to_owned(),
            });
        }
    }
    Ok(())
}

/// The first known-public key the node holds active and the first verifying
/// signer that is neither known-public nor official: on a development node
/// this means anything signed with the public key loads beside that signer's
/// bundles. Doctor warns of it; it is not refused.
pub fn known_public_beside_third_party<'a>(
    held: impl IntoIterator<Item = (&'a str, SignerStatus)>,
    verifying: impl IntoIterator<Item = &'a str>,
) -> Option<(&'a str, &'a str)> {
    let third_party = verifying
        .into_iter()
        .find(|fingerprint| !is_known_public(fingerprint) && !is_official(fingerprint))?;
    let known_public = held.into_iter().find(|(fingerprint, status)| {
        is_known_public(fingerprint) && *status == SignerStatus::Active
    })?;
    Some((known_public.0, third_party))
}

/// The first key the node holds Active whose private half is published, or
/// `None`. While such a key is trusted, anything anyone signs with it loads,
/// so a node holding it admits no principal other than its own operator
/// unless its operator declares it a rehearsal node. A retired or revoked key
/// does not count: a retired signer admits no new registration and verifies
/// only what the node held when it was retired.
pub fn active_known_public<'a>(
    held: impl IntoIterator<Item = (&'a str, SignerStatus)>,
) -> Option<&'a str> {
    held.into_iter()
        .find(|(fingerprint, status)| {
            *status == SignerStatus::Active
                && (is_known_public(fingerprint) || test_known_public::contains(fingerprint))
        })
        .map(|(fingerprint, _)| fingerprint)
}

/// Tests cannot pin the development key on every fixture node, so a test may
/// mark one of its own keys as known-public on the current thread, for
/// [`active_known_public`] only. It feeds no other judgement, so it can make
/// the admission guard refuse more, never anything load or verify more.
#[cfg(any(test, feature = "test-support"))]
mod test_known_public {
    use std::cell::RefCell;

    thread_local! {
        static ADDED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn contains(fingerprint: &str) -> bool {
        ADDED.with(|added| added.borrow().iter().any(|f| f == fingerprint))
    }

    /// Keeps `fingerprint` known-public on this thread until dropped.
    pub struct TreatedAsKnownPublic(String);

    impl Drop for TreatedAsKnownPublic {
        fn drop(&mut self) {
            ADDED.with(|added| added.borrow_mut().retain(|f| f != &self.0));
        }
    }

    pub fn treat_as_known_public(fingerprint: &str) -> TreatedAsKnownPublic {
        ADDED.with(|added| added.borrow_mut().push(fingerprint.to_owned()));
        TreatedAsKnownPublic(fingerprint.to_owned())
    }
}

#[cfg(not(any(test, feature = "test-support")))]
mod test_known_public {
    pub(super) fn contains(_fingerprint: &str) -> bool {
        false
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use test_known_public::{TreatedAsKnownPublic, treat_as_known_public};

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
    const OFFICIAL: &str = "c9d7301fba468b669d91a6000e9b6a4158c0e615dea4fe1f99906b8c9214bc28";
    const THIRD_PARTY: &str = "b600306c00000000000000000000000000000000000000000000000000000000";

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
    fn the_official_list_holds_distinct_canonical_fingerprints_none_known_public() {
        assert!(OFFICIAL_PUBLISHER_FINGERPRINTS.contains(&OFFICIAL));
        let mut seen = std::collections::BTreeSet::new();
        for fingerprint in OFFICIAL_PUBLISHER_FINGERPRINTS {
            assert_eq!(fingerprint.len(), 64);
            assert!(
                fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
            assert!(!is_known_public(fingerprint));
            assert!(seen.insert(*fingerprint), "listed twice: {fingerprint}");
        }
    }

    #[test]
    fn a_pure_development_node_passes_active_or_retired() {
        for status in [SignerStatus::Active, SignerStatus::Retired] {
            assert!(judge_mixed_node_with(false, [(DEV, status)], [DEV]).is_ok());
        }
        assert!(judge_mixed_node_with(false, [(DEV, SignerStatus::Active)], []).is_ok());
    }

    #[test]
    fn the_official_key_held_but_verifying_nothing_does_not_make_a_development_node_mixed() {
        // Every node pins the official key at init; only an official signer of
        // the profile or a bundle makes the node mixed.
        let held = [
            (OFFICIAL, SignerStatus::Active),
            (DEV, SignerStatus::Active),
        ];
        assert!(judge_mixed_node_with(false, held, [DEV]).is_ok());
    }

    #[test]
    fn a_development_node_with_a_third_party_bundle_passes_and_is_reported() {
        let held = [
            (OFFICIAL, SignerStatus::Active),
            (DEV, SignerStatus::Active),
            (THIRD_PARTY, SignerStatus::Active),
        ];
        assert!(judge_mixed_node_with(false, held, [DEV, THIRD_PARTY]).is_ok());
        assert_eq!(
            known_public_beside_third_party(held, [DEV, THIRD_PARTY]),
            Some((DEV, THIRD_PARTY))
        );
        assert_eq!(known_public_beside_third_party(held, [DEV]), None);
        assert_eq!(
            known_public_beside_third_party([(OFFICIAL, SignerStatus::Active)], [THIRD_PARTY]),
            None,
            "no known-public key held, nothing to report"
        );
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
        assert_eq!(refused.official_signer, OFFICIAL);
        assert!(
            refused
                .to_string()
                .contains(KNOWN_PUBLIC_TRUST_REFUSED_CODE)
        );
    }

    #[test]
    fn a_bundle_verifying_under_a_retired_official_key_beside_active_development_trust_is_refused()
    {
        let held = [
            (OFFICIAL, SignerStatus::Retired),
            (DEV, SignerStatus::Active),
        ];
        let refused = judge_mixed_node_with(false, held, [DEV, OFFICIAL]).unwrap_err();
        assert_eq!(refused.official_signer, OFFICIAL);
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
    fn a_key_treated_as_official_in_a_test_only_adds_refusals_and_ends_with_its_guard() {
        assert!(!is_official(THIRD_PARTY));
        {
            let _official = treat_as_official(THIRD_PARTY);
            assert!(is_official(THIRD_PARTY));
            assert!(
                judge_mixed_node_with(false, [(DEV, SignerStatus::Active)], [THIRD_PARTY]).is_err()
            );
        }
        assert!(!is_official(THIRD_PARTY));
    }

    #[test]
    fn the_shipped_build_admits_a_retired_known_public_key() {
        const {
            assert!(
                RETIRED_KNOWN_PUBLIC_ADMITTED,
                "admitted because new registrations under a retired signer are refused"
            )
        };
    }

    #[test]
    fn only_an_active_known_public_key_counts_as_trusted() {
        assert_eq!(
            active_known_public([(DEV, SignerStatus::Active)]),
            Some(DEV)
        );
        assert_eq!(active_known_public([(DEV, SignerStatus::Retired)]), None);
        assert_eq!(active_known_public([(DEV, SignerStatus::Revoked)]), None);
        assert_eq!(
            active_known_public([
                (OFFICIAL, SignerStatus::Active),
                (THIRD_PARTY, SignerStatus::Active)
            ]),
            None
        );
    }

    #[test]
    fn a_key_treated_as_known_public_counts_only_while_held_and_only_here() {
        {
            let _held = treat_as_known_public(THIRD_PARTY);
            assert_eq!(
                active_known_public([(THIRD_PARTY, SignerStatus::Active)]),
                Some(THIRD_PARTY)
            );
            // It feeds no other judgement.
            assert!(!is_known_public(THIRD_PARTY));
        }
        assert_eq!(
            active_known_public([(THIRD_PARTY, SignerStatus::Active)]),
            None
        );
    }
}
