//! Whether a node may admit a principal while it trusts a publicly known key.
//!
//! The repository's development publisher key is public, so a node that trusts
//! it Active loads whatever anyone signs with it. Such a node admits no
//! principal other than its configured operator (the operator key and the
//! operator's principal record) and its own node key: a key grant, a renewal,
//! a sign-up, a remote principal, a pinned principal record of anyone else, a
//! key added to anyone else's record, and an Operator-role signer pinned for a
//! person are each refused with [`KNOWN_PUBLIC_ADMISSION_REFUSED_CODE`]. An
//! Operator-role signer the operator pinned is a person, never the configured
//! operator, and is not exempt.
//!
//! The judgement keys on who the subject is, never on a marker in a record.
//! It is lifted only on a node whose operator applied the
//! `known_public_trust: rehearsal` policy section, and it changes nothing on a
//! node that trusts no Active known-public key.
//!
//! Every admission site calls [`judge`]; a source guard over the grant writers
//! and the principal-pin apply keeps that list complete.

use std::path::Path;

use ryeos_engine::trust::TrustStore;
use ryeos_state::principal_id::PrincipalId;

use crate::node_policy::sections::known_public_trust::KnownPublicTrust;
use crate::operator_identity::OperatorPublicIdentity;

/// Refusal code, stable for tests, doctor and clients.
pub const KNOWN_PUBLIC_ADMISSION_REFUSED_CODE: &str = "known_public_trust_with_admitted_person";

/// The line a node trusting an Active known-public key shows every principal
/// at sign-in and sign-up.
pub const TRUST_NOTICE: &str = "this node runs code signed by a publicly known key: anyone can \
                                sign code it will load";

/// Who an admission is for.
#[derive(Debug, Clone, Copy)]
pub enum AdmissionSubject<'a> {
    /// A key, as `fp:<hex>` or bare hex.
    Key(&'a str),
    /// A principal, by its id.
    Principal(&'a PrincipalId),
}

/// An admission refused on a node that trusts an Active known-public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPublicAdmissionRefused {
    /// The known-public key the node trusts.
    pub known_public: String,
    /// The principal or key that was to be admitted.
    pub subject: String,
}

impl KnownPublicAdmissionRefused {
    pub fn code(&self) -> &'static str {
        KNOWN_PUBLIC_ADMISSION_REFUSED_CODE
    }
}

impl std::fmt::Display for KnownPublicAdmissionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: this node trusts the publicly known key {}, so anyone can sign code it loads, \
             and it admits no principal other than its operator; {} was not admitted. Move the \
             node off the development key, or, on a node run only for rehearsal, apply the \
             `known_public_trust` policy section with `mode: rehearsal` through \
             `node.policy-apply`",
            self.code(),
            self.known_public,
            self.subject
        )
    }
}

impl std::error::Error for KnownPublicAdmissionRefused {}

/// The Active known-public key `trust` holds, or `None`.
pub fn active_known_public(trust: &TrustStore) -> Option<String> {
    ryeos_engine::trust::active_known_public(
        trust
            .records()
            .map(|record| (record.fingerprint.as_str(), record.status)),
    )
    .map(str::to_owned)
}

/// The notice to show every principal, when the node trusts an Active
/// known-public key.
pub fn trust_notice(trust: &TrustStore) -> Option<&'static str> {
    active_known_public(trust).map(|_| TRUST_NOTICE)
}

/// Whether the node at `app_root`, trusting `trust` under `policy`, may admit
/// `subject`.
pub fn judge(
    app_root: &Path,
    trust: &TrustStore,
    policy: KnownPublicTrust,
    subject: AdmissionSubject<'_>,
) -> Result<(), KnownPublicAdmissionRefused> {
    let Some(known_public) = active_known_public(trust) else {
        return Ok(());
    };
    if policy.is_rehearsal() || is_exempt(app_root, trust, subject) {
        return Ok(());
    }
    Err(KnownPublicAdmissionRefused {
        known_public,
        subject: match subject {
            AdmissionSubject::Key(key) => key.to_owned(),
            AdmissionSubject::Principal(principal) => principal.to_string(),
        },
    })
}

/// The judgement on a stopped node, as the offline operations and the CLI
/// read it: the node's signer registry and installed policy generation, from
/// disk.
pub fn judge_stopped_node(app_root: &Path, subject: AdmissionSubject<'_>) -> anyhow::Result<()> {
    let trust = TrustStore::load_node_registry(app_root)?;
    // The rule binds only a node that trusts an Active known-public key. A
    // node that does not is never asked for its policy generation, so a
    // generation another section leaves incomplete cannot fail an admission
    // this rule has nothing to say about.
    if active_known_public(&trust).is_none() {
        return Ok(());
    }
    let policy = installed_policy(app_root, &trust)?;
    judge(app_root, &trust, policy, subject).map_err(anyhow::Error::new)
}

/// What the installed policy generation says. A node with no generation at
/// all is no rehearsal node; one whose generation cannot be read is an error.
pub fn installed_policy(app_root: &Path, trust: &TrustStore) -> anyhow::Result<KnownPublicTrust> {
    if lillux::inspect_optional_entry_no_follow(&crate::node_policy::generation::policy_directory(
        app_root,
    ))?
    .is_none()
    {
        return Ok(KnownPublicTrust::Refuse);
    }
    let snapshot = crate::node_policy::load_snapshot(
        app_root,
        trust,
        &crate::node_policy::NodePolicyTable::new(),
    )?;
    Ok(KnownPublicTrust::of(&snapshot))
}

/// The line shown when the node trusts no Active known-public key but its
/// policy still declares a rehearsal node: the section is inert there and
/// should go.
pub const REHEARSAL_LEFT_BEHIND: &str = "this node no longer trusts an Active publicly known key, \
                                         but its policy still declares `known_public_trust` \
                                         with `mode: rehearsal`; the section is inert now: \
                                         remove it with `node.policy-apply`";

/// [`REHEARSAL_LEFT_BEHIND`] when it applies to the stopped node at
/// `app_root`.
pub fn rehearsal_left_behind(app_root: &Path) -> anyhow::Result<Option<&'static str>> {
    let trust = TrustStore::load_node_registry(app_root)?;
    let policy = installed_policy(app_root, &trust)?;
    Ok(
        (policy.is_rehearsal() && active_known_public(&trust).is_none())
            .then_some(REHEARSAL_LEFT_BEHIND),
    )
}

/// Where a node stands on the rule, for doctor and the daemon's start log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPublicStanding {
    /// The Active known-public key the node trusts, if any.
    pub known_public: Option<String>,
    /// Whether the policy declares a rehearsal node.
    pub rehearsal: bool,
    /// Grants (by fingerprint) of keys other than the configured operator's
    /// and the node's own. Read only on a guarded node: one that trusts an
    /// Active known-public key and is no rehearsal node.
    pub other_grants: Vec<String>,
    /// Pinned principal records (by principal id) other than the configured
    /// operator's and the node's own. Read only on a guarded node.
    pub other_pins: Vec<String>,
}

impl KnownPublicStanding {
    /// A guarded node that already holds grants or pins of others: admitted
    /// before the rule, or by hand.
    pub fn others_present(&self) -> bool {
        self.known_public.is_some()
            && !self.rehearsal
            && !(self.other_grants.is_empty() && self.other_pins.is_empty())
    }
}

/// Read the standing of the node at `app_root`: its trust, its policy and,
/// on a guarded node, the grants in `auth_dir` (verified under `node`) and
/// the pinned records of anyone but the node's own.
pub fn standing(
    app_root: &Path,
    trust: &TrustStore,
    policy: KnownPublicTrust,
    node: &crate::identity::NodeIdentity,
    auth_dir: &Path,
) -> anyhow::Result<KnownPublicStanding> {
    let known_public = active_known_public(trust);
    let rehearsal = policy.is_rehearsal();
    let mut standing = KnownPublicStanding {
        known_public,
        rehearsal,
        other_grants: Vec::new(),
        other_pins: Vec::new(),
    };
    if standing.known_public.is_none() || rehearsal {
        return Ok(standing);
    }
    for inspection in crate::identity::inspect_authorized_keys(auth_dir, node)? {
        let crate::identity::GrantFileState::Current(grant) = &inspection.state else {
            continue;
        };
        if !is_exempt(app_root, trust, AdmissionSubject::Key(&grant.fingerprint)) {
            standing.other_grants.push(grant.fingerprint.clone());
        }
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)?;
    for pin in ryeos_engine::trust::load_principal_pins(app_root, &node_key)
        .map_err(|error| anyhow::anyhow!("{error}"))?
    {
        if !is_exempt(app_root, trust, AdmissionSubject::Principal(&pin.principal)) {
            standing.other_pins.push(pin.principal.to_string());
        }
    }
    Ok(standing)
}

/// The configured operator's key or principal record, or this node's own key.
/// An operator identity that cannot be read exempts nothing.
fn is_exempt(app_root: &Path, trust: &TrustStore, subject: AdmissionSubject<'_>) -> bool {
    let mut own_keys = Vec::new();
    if let Ok(operator) = OperatorPublicIdentity::load(app_root) {
        own_keys.push(operator.fingerprint().to_owned());
    }
    if let Some(node) = trust.node_fingerprint() {
        own_keys.push(node);
    }
    match subject {
        AdmissionSubject::Key(key) => {
            let bare = key.strip_prefix("fp:").unwrap_or(key);
            !bare.is_empty() && own_keys.iter().any(|own| own == bare)
        }
        // The principal a key belongs to is the ownership resolver's answer,
        // never computed here: an own key owns its principal, and a record
        // pinned for it extends that principal.
        AdmissionSubject::Principal(principal) => own_keys.iter().any(|own| {
            trust
                .owner_for(own)
                .is_ok_and(|owner| owner.principal == *principal)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeIdentity;
    use crate::operator_identity::test_support::install_operator;
    use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus};

    struct Node {
        root: tempfile::TempDir,
        node: NodeIdentity,
        operator: NodeIdentity,
        publisher: lillux::crypto::SigningKey,
    }

    fn node() -> Node {
        let root = tempfile::tempdir().unwrap();
        let node = NodeIdentity::create(&root.path().join("node.pem")).unwrap();
        node.write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
            .unwrap();
        let operator = install_operator(root.path(), &node);
        Node {
            root,
            node,
            operator,
            publisher: lillux::crypto::SigningKey::from_bytes(&[7u8; 32]),
        }
    }

    impl Node {
        /// The node's trust with the publisher key held at `status`.
        fn trust(&self, status: SignerStatus) -> TrustStore {
            let record = SignerRecord::new(
                &self.publisher.verifying_key(),
                "publisher",
                SignerRole::Publisher,
                SignerScope::publisher_default(),
                status,
            );
            TrustStore::load_node_registry(self.root.path())
                .unwrap()
                .with_registry_record_for_tests(record)
        }

        fn publisher_fp(&self) -> String {
            ryeos_engine::trust::compute_fingerprint(&self.publisher.verifying_key())
        }
    }

    /// A principal of someone else: any well-formed principal id the node's
    /// own keys do not own.
    fn another_principal() -> PrincipalId {
        format!("pid:v1:{}", "2".repeat(64)).parse().unwrap()
    }

    const PERSON: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn a_person_is_refused_while_a_known_public_key_is_trusted() {
        let node = node();
        let _known = ryeos_engine::trust::treat_as_known_public(&node.publisher_fp());
        let trust = node.trust(SignerStatus::Active);
        let person = another_principal();
        for subject in [
            AdmissionSubject::Key(PERSON),
            AdmissionSubject::Key(&format!("fp:{PERSON}")),
            AdmissionSubject::Principal(&person),
        ] {
            let refused = judge(node.root.path(), &trust, KnownPublicTrust::Refuse, subject)
                .expect_err("a person is refused");
            assert_eq!(refused.code(), KNOWN_PUBLIC_ADMISSION_REFUSED_CODE);
            assert_eq!(refused.known_public, node.publisher_fp());
            assert!(refused.to_string().contains("mode: rehearsal"));
        }
        assert_eq!(trust_notice(&trust), Some(TRUST_NOTICE));
    }

    #[test]
    fn the_configured_operator_and_the_node_itself_are_admitted() {
        let node = node();
        let _known = ryeos_engine::trust::treat_as_known_public(&node.publisher_fp());
        let trust = node.trust(SignerStatus::Active);
        let operator = node.operator.fingerprint().to_owned();
        let own = node.node.fingerprint().to_owned();
        // The operator's principal is the ownership resolver's answer for its
        // key, as the judgement itself reads it.
        let operator_principal = trust.owner_for(&operator).unwrap().principal;
        for subject in [
            AdmissionSubject::Key(&operator),
            AdmissionSubject::Key(&format!("fp:{operator}")),
            AdmissionSubject::Principal(&operator_principal),
            AdmissionSubject::Key(&own),
        ] {
            judge(node.root.path(), &trust, KnownPublicTrust::Refuse, subject)
                .expect("the operator and the node are their own");
        }
    }

    #[test]
    fn an_operator_role_signer_other_than_the_configured_operator_is_a_person() {
        let node = node();
        let _known = ryeos_engine::trust::treat_as_known_public(&node.publisher_fp());
        let second = lillux::crypto::SigningKey::from_bytes(&[9u8; 32]);
        let record = SignerRecord::new(
            &second.verifying_key(),
            "second operator",
            SignerRole::Operator,
            SignerScope::operator_default(),
            SignerStatus::Active,
        );
        let trust = node
            .trust(SignerStatus::Active)
            .with_registry_record_for_tests(record);
        let fingerprint = ryeos_engine::trust::compute_fingerprint(&second.verifying_key());
        judge(
            node.root.path(),
            &trust,
            KnownPublicTrust::Refuse,
            AdmissionSubject::Key(&fingerprint),
        )
        .expect_err("an Operator-role signer is a person, not the configured operator");
    }

    #[test]
    fn a_rehearsal_node_admits_and_a_node_without_an_active_known_public_key_is_untouched() {
        let node = node();
        let person = AdmissionSubject::Key(PERSON);
        {
            let _known = ryeos_engine::trust::treat_as_known_public(&node.publisher_fp());
            let trust = node.trust(SignerStatus::Active);
            judge(
                node.root.path(),
                &trust,
                KnownPublicTrust::Rehearsal,
                person,
            )
            .expect("a rehearsal node admits");
            for status in [SignerStatus::Retired, SignerStatus::Revoked] {
                let trust = node.trust(status);
                judge(node.root.path(), &trust, KnownPublicTrust::Refuse, person)
                    .expect("a retired or revoked known-public key does not count");
                assert_eq!(trust_notice(&trust), None);
            }
        }
        let trust = node.trust(SignerStatus::Active);
        judge(node.root.path(), &trust, KnownPublicTrust::Refuse, person)
            .expect("no known-public key, nothing refused");
        assert_eq!(trust_notice(&trust), None);
    }

    #[test]
    fn an_unreadable_operator_identity_exempts_no_one_but_the_node() {
        let node = node();
        let _known = ryeos_engine::trust::treat_as_known_public(&node.publisher_fp());
        let trust = node.trust(SignerStatus::Active);
        std::fs::remove_file(
            ryeos_engine::roots::RuntimeRoot::new(node.root.path().to_path_buf())
                .operator_genesis_path(),
        )
        .unwrap();
        let operator = node.operator.fingerprint().to_owned();
        judge(
            node.root.path(),
            &trust,
            KnownPublicTrust::Refuse,
            AdmissionSubject::Key(&operator),
        )
        .expect_err("an operator identity that cannot be read exempts nothing");
        let own = node.node.fingerprint().to_owned();
        judge(
            node.root.path(),
            &trust,
            KnownPublicTrust::Refuse,
            AdmissionSubject::Key(&own),
        )
        .expect("the node key stays its own");
    }

    #[test]
    fn a_node_without_an_active_known_public_key_is_not_asked_for_its_policy() {
        let node = node();
        // A generation that holds nothing the node-policy table requires.
        let policies = crate::node_policy::generation::policy_directory(node.root.path());
        std::fs::create_dir_all(&policies).unwrap();
        std::fs::write(policies.join("isolation.yaml"), "not a signed policy\n").unwrap();
        judge_stopped_node(node.root.path(), AdmissionSubject::Key(PERSON))
            .expect("no known-public key, so the policy generation is never read");
    }
}
