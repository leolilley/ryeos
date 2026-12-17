//! An item's trust class as a reader shows it, judged from the source bytes
//! the reader holds, and the label and namespace parts of a bare id.
//!
//! One definition for every read that lists or shows items, so a listing and
//! the views over it never judge an item two ways.

use serde::Serialize;

use ryeos_engine::contracts::{ItemSpace, LogicalProject, SignatureEnvelope, TrustClass};
use ryeos_engine::item_resolution::parse_signature_header;
use ryeos_engine::trust::{SignerContext, TrustStore, verify_item_signature};

#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSummary {
    /// "trusted", "untrusted", "unsigned", or "unknown".
    pub class: String,
    /// Ed25519 signer fingerprint (SHA-256 hex of verifying key), if signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Why a project item is not trusted when the class alone would
    /// mislead: the session states no project identity, so no scoped signer
    /// can be judged for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Trust class of item source bytes already read, so a caller that shows text
/// from those bytes shows exactly what was verified.
pub fn classify_trust_of_source(
    raw: &str,
    envelope: Option<&SignatureEnvelope>,
    trust_store: &TrustStore,
    space: ItemSpace,
    kind: &str,
    project: &LogicalProject,
) -> Option<TrustSummary> {
    let Some(envelope) = envelope else {
        return Some(TrustSummary {
            class: "unknown".into(),
            signer: None,
            reason: None,
        });
    };

    let Some(header) = parse_signature_header(raw, envelope) else {
        return Some(TrustSummary {
            class: "unsigned".into(),
            signer: None,
            reason: None,
        });
    };

    let ctx = SignerContext::new(space, kind, project);
    let class = match verify_item_signature(raw, &header, envelope, trust_store, &ctx) {
        Ok((TrustClass::Trusted, _)) => "trusted",
        Ok((TrustClass::Untrusted, _)) => "untrusted",
        Ok((TrustClass::Unsigned, _)) => "unsigned",
        Err(_) => "untrusted",
    };

    // The fingerprint of an item that did not verify under a pinned key is only
    // what its header claims, so it is shown for a trusted item alone.
    let signer = (class == "trusted").then(|| header.signer_fingerprint.clone());
    let reason = (class == "untrusted"
        && space == ItemSpace::Project
        && matches!(
            project,
            LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered)
        ))
    .then(|| "no project identity for this session".to_owned());
    Some(TrustSummary {
        class: class.into(),
        signer,
        reason,
    })
}

/// The last segment of a bare id.
pub fn label_for_bare_id(bare_id: &str) -> String {
    bare_id
        .rsplit_once('/')
        .map(|(_, label)| label)
        .unwrap_or(bare_id)
        .to_owned()
}

/// Everything before the last segment of a bare id, when it has more than
/// one.
pub fn namespace_for_bare_id(bare_id: &str) -> Option<String> {
    bare_id
        .rsplit_once('/')
        .map(|(namespace, _)| namespace.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::trust::{TrustedSigner, compute_fingerprint};

    #[test]
    fn label_and_namespace_split_bare_ids() {
        assert_eq!(label_for_bare_id("ryeos/ryeos-ui/graph"), "graph");
        assert_eq!(
            namespace_for_bare_id("ryeos/ryeos-ui/graph"),
            Some("ryeos/ryeos-ui".into())
        );
        assert_eq!(label_for_bare_id("leaf"), "leaf");
        assert_eq!(namespace_for_bare_id("leaf"), None);
    }

    #[test]
    fn classify_trust_does_not_trust_tampered_signed_content() {
        let signing_key = Ed25519SigningKey::from_seed(&[11u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let fingerprint = compute_fingerprint(&verifying_key);
        let trust_store = TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fingerprint.clone(),
            verifying_key,
            label: Some("test".into()),
        }]);
        let envelope = SignatureEnvelope {
            prefix: "#".into(),
            suffix: None,
            after_shebang: false,
        };

        let body = "name: trusted\n";
        let signed = lillux::signature::sign_content_at(
            body,
            &signing_key,
            "#",
            None,
            "2026-05-27T00:00:00Z",
        );
        let trusted = classify_trust_of_source(
            &signed,
            Some(&envelope),
            &trust_store,
            ItemSpace::Bundle,
            "config",
            &ryeos_engine::trust::NO_PROJECT,
        )
        .expect("signed item should classify");
        assert_eq!(trusted.class, "trusted");
        assert_eq!(trusted.signer.as_deref(), Some(fingerprint.as_str()));

        let tampered = signed.replace(body, "name: tampered\n");
        let tampered = classify_trust_of_source(
            &tampered,
            Some(&envelope),
            &trust_store,
            ItemSpace::Bundle,
            "config",
            &ryeos_engine::trust::NO_PROJECT,
        )
        .expect("tampered signed item should classify");
        assert_ne!(tampered.class, "trusted");
    }

    #[test]
    fn classify_trust_of_source_shows_a_signer_only_for_a_pinned_key() {
        let signing_key = Ed25519SigningKey::from_seed(&[12u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let fingerprint = compute_fingerprint(&verifying_key);
        let envelope = SignatureEnvelope {
            prefix: "#".into(),
            suffix: None,
            after_shebang: false,
        };
        let signed = lillux::signature::sign_content_at(
            "name: item\n",
            &signing_key,
            "#",
            None,
            "2026-05-27T00:00:00Z",
        );

        let pinned = TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fingerprint.clone(),
            verifying_key,
            label: Some("test".into()),
        }]);
        let trusted = classify_trust_of_source(
            &signed,
            Some(&envelope),
            &pinned,
            ItemSpace::Bundle,
            "config",
            &ryeos_engine::trust::NO_PROJECT,
        )
        .expect("signed source should classify");
        assert_eq!(trusted.class, "trusted");
        assert_eq!(trusted.signer.as_deref(), Some(fingerprint.as_str()));

        let unpinned = TrustStore::from_signers(Vec::new());
        let untrusted = classify_trust_of_source(
            &signed,
            Some(&envelope),
            &unpinned,
            ItemSpace::Bundle,
            "config",
            &ryeos_engine::trust::NO_PROJECT,
        )
        .expect("hash-valid source should classify");
        assert_eq!(untrusted.class, "untrusted");
        assert_eq!(untrusted.signer, None);
    }

    #[test]
    fn an_item_of_a_kind_with_no_signature_envelope_is_unknown() {
        let summary = classify_trust_of_source(
            "anything",
            None,
            &TrustStore::from_signers(Vec::new()),
            ItemSpace::Bundle,
            "config",
            &ryeos_engine::trust::NO_PROJECT,
        )
        .unwrap();
        assert_eq!(summary.class, "unknown");
        assert!(summary.signer.is_none());
    }
}
