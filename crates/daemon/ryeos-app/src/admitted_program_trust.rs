//! Current trust checks over retained source authority; never resolves names.
use anyhow::{Result, anyhow, bail};
use ryeos_engine::contracts::ItemSpace;
use ryeos_engine::resolution::TrustClass;
use ryeos_engine::trust::TrustStore;

/// Verify exact retained signed bytes against their captured identity and the
/// current trust store. The returned body is not launch or cleanup permission.
/// Callers retain their own descriptor decoding, admission and error stages.
pub fn verify_admitted_signed_descriptor_document(
    document: &str,
    expected_content_hash: &str,
    expected_signer: &str,
    trust_store: &TrustStore,
) -> Result<String> {
    let header =
        lillux::signature::parse_signature_line(document.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| anyhow!("admitted descriptor has no valid signature header"))?;
    let body = lillux::signature::strip_signature_lines(document);
    let observed_hash = lillux::signature::content_hash(&body);
    if observed_hash != expected_content_hash
        || header.content_hash != expected_content_hash
        || header.signer_fingerprint != expected_signer
    {
        bail!("admitted descriptor document contradicts its sealed identity");
    }
    let signer = trust_store.get(expected_signer).ok_or_else(|| {
        anyhow!("admitted descriptor signer is no longer trusted: {expected_signer}")
    })?;
    if !lillux::signature::verify_line_signature(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        expected_content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
        &signer.verifying_key,
    ) {
        bail!("admitted descriptor signature no longer verifies");
    }
    trust_store.refuse_retired_unheld(
        expected_signer,
        expected_content_hash,
        "admitted descriptor document",
    )?;
    Ok(body)
}

pub struct CurrentTrust<'a> {
    pub node: &'a TrustStore,
    pub project: &'a TrustStore,
}

impl<'a> CurrentTrust<'a> {
    pub fn from_current_policy(
        engine: &'a ryeos_engine::engine::Engine,
        project_trust: &'a TrustStore,
    ) -> Self {
        Self {
            node: &engine.node_trust_store,
            project: project_trust,
        }
    }

    /// Judge one captured contributor again under current trust.
    /// `content_digest` is the digest of the contributor's content captured
    /// with it; a retired signer passes only when that content is among what
    /// the node held when it retired the signer.
    pub fn validate(
        &self,
        label: &str,
        source_space: ItemSpace,
        trust_class: TrustClass,
        signer: Option<&str>,
        content_digest: &str,
    ) -> Result<()> {
        match (source_space, trust_class, signer) {
            (ItemSpace::Bundle, TrustClass::TrustedBundle, Some(signer)) => {
                validate_signer(label, signer)?;
                if !self.node.is_trusted(signer) {
                    bail!("{label} signer is no longer node-trusted: {signer}");
                }
                self.node
                    .refuse_retired_unheld(signer, content_digest, label)?;
            }
            (ItemSpace::Project, TrustClass::TrustedProject, Some(signer)) => {
                validate_signer(label, signer)?;
                if !self.project.is_trusted(signer) {
                    bail!("{label} signer is no longer project-trusted: {signer}");
                }
                self.project
                    .refuse_retired_unheld(signer, content_digest, label)?;
            }
            (ItemSpace::Node, TrustClass::TrustedNode, Some(signer)) => {
                validate_signer(label, signer)?;
                if !self.node.is_trusted(signer) {
                    bail!("{label} signer is no longer node-trusted: {signer}");
                }
                self.node
                    .refuse_retired_unheld(signer, content_digest, label)?;
            }
            (
                ItemSpace::Bundle | ItemSpace::Project | ItemSpace::Node,
                TrustClass::UntrustedProject,
                Some(signer),
            ) => validate_signer(label, signer)?,
            (
                ItemSpace::Bundle | ItemSpace::Project | ItemSpace::Node,
                TrustClass::Unsigned,
                None,
            ) => {}
            (
                _,
                TrustClass::TrustedBundle | TrustClass::TrustedProject | TrustClass::TrustedNode,
                None,
            ) => {
                bail!("{label} was admitted as trusted without a signer");
            }
            (_, TrustClass::UntrustedProject, None) => {
                bail!("{label} was admitted as signed-untrusted without a signer");
            }
            (_, TrustClass::Unsigned, Some(_)) => {
                bail!("{label} was admitted as unsigned but carries a signer");
            }
            (ItemSpace::Project, TrustClass::TrustedBundle, Some(_))
            | (ItemSpace::Project, TrustClass::TrustedNode, Some(_))
            | (ItemSpace::Bundle, TrustClass::TrustedProject, Some(_))
            | (ItemSpace::Bundle, TrustClass::TrustedNode, Some(_))
            | (ItemSpace::Node, TrustClass::TrustedBundle, Some(_))
            | (ItemSpace::Node, TrustClass::TrustedProject, Some(_)) => {
                bail!("{label} trust class contradicts its admitted source space");
            }
        }
        Ok(())
    }
}

fn validate_signer(label: &str, signer: &str) -> Result<()> {
    if let Err(error) = lillux::crypto::Fingerprint::parse(signer) {
        bail!("{label} carries a non-canonical signer fingerprint: {error}");
    }
    Ok(())
}

pub fn validate_hook_plan_current_trust(
    engine: &ryeos_engine::engine::Engine,
    project_trust: &TrustStore,
    plan: &ryeos_engine::hooks::EffectiveHookPlan,
) -> Result<()> {
    let policy = CurrentTrust::from_current_policy(engine, project_trust);
    validate_hook_plan_trust(&policy, plan)
}

pub fn validate_hook_plan_trust(
    policy: &CurrentTrust<'_>,
    plan: &ryeos_engine::hooks::EffectiveHookPlan,
) -> Result<()> {
    plan.validate().map_err(|error| anyhow!(error))?;
    for source in &plan.sources {
        if !lillux::valid_hash(&source.source_raw_content_digest)
            || source
                .source_raw_content_digest
                .bytes()
                .any(|byte| byte.is_ascii_uppercase())
        {
            bail!(
                "admitted hook source `{}` carries an invalid raw-content digest",
                source.canonical_ref
            );
        }
        policy.validate(
            &format!("admitted hook source `{}`", source.canonical_ref),
            source.source_space,
            source.trust_class,
            Some(&source.signer_fingerprint),
            &source.source_raw_content_digest,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::trust::{
        RetiredHoldings, SignerRecord, SignerRole, SignerScope, SignerStatus,
    };

    /// The captured content digest of the contributor the tests judge.
    const HELD_DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// A node store holding one publisher record in `status`, and that
    /// publisher's fingerprint. A retired publisher holds [`HELD_DIGEST`].
    fn node_store_with_contributor(status: SignerStatus) -> (TrustStore, String) {
        let node = Ed25519SigningKey::from_seed(&[3; 32]).public_key();
        let contributor = Ed25519SigningKey::from_seed(&[4; 32]).public_key();
        let mut record = SignerRecord::new(
            &contributor,
            "contributor",
            SignerRole::Publisher,
            SignerScope::publisher_default(),
            status,
        );
        record.event = "e".repeat(64);
        let fingerprint = record.fingerprint.clone();
        let store = TrustStore::from_registry(node, vec![record])
            .unwrap()
            .with_retired_holdings(RetiredHoldings::new(
                &fingerprint,
                [HELD_DIGEST.to_string()].into(),
            ));
        assert_eq!(store.signer(&fingerprint).unwrap().status, status);
        (store, fingerprint)
    }

    #[test]
    fn recovery_passes_with_a_retired_contributor() {
        let (node, fingerprint) = node_store_with_contributor(SignerStatus::Retired);
        assert!(node.is_retired(&fingerprint));
        let project = TrustStore::empty();
        let trust = CurrentTrust {
            node: &node,
            project: &project,
        };
        trust
            .validate(
                "admitted hook source",
                ItemSpace::Bundle,
                TrustClass::TrustedBundle,
                Some(&fingerprint),
                HELD_DIGEST,
            )
            .expect("a retired signer still verifies what the node already holds");
    }

    #[test]
    fn retired_contributor_not_in_holdings_blocks_recovery() {
        let (node, fingerprint) = node_store_with_contributor(SignerStatus::Retired);
        let project = TrustStore::empty();
        let trust = CurrentTrust {
            node: &node,
            project: &project,
        };
        let unheld = "2".repeat(64);
        let error = trust
            .validate(
                "admitted hook source",
                ItemSpace::Bundle,
                TrustClass::TrustedBundle,
                Some(&fingerprint),
                &unheld,
            )
            .expect_err("a retired signer verifies only what the node held at retirement");
        let refusal = error
            .downcast_ref::<ryeos_engine::trust::TrustError>()
            .expect("typed trust refusal");
        assert_eq!(refusal.code(), "trust_signer_retired_unheld");
        assert!(error.to_string().contains(&unheld), "{error:#}");
    }

    #[test]
    fn recovery_refuses_a_revoked_contributor_record() {
        let (node, fingerprint) = node_store_with_contributor(SignerStatus::Revoked);
        let project = TrustStore::empty();
        let trust = CurrentTrust {
            node: &node,
            project: &project,
        };
        let error = trust
            .validate(
                "admitted hook source",
                ItemSpace::Bundle,
                TrustClass::TrustedBundle,
                Some(&fingerprint),
                HELD_DIGEST,
            )
            .expect_err("a revoked signer verifies nothing");
        assert!(
            error.to_string().contains("no longer node-trusted"),
            "{error:#}"
        );
    }
}

#[cfg(test)]
mod signer_case_tests {
    use super::*;

    #[test]
    fn an_uppercase_signer_fingerprint_is_refused() {
        validate_signer("hook", &"ab".repeat(32)).unwrap();
        let error = validate_signer("hook", &"AB".repeat(32))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("hook carries a non-canonical signer fingerprint"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
    }
}
