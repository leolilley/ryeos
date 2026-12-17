//! The planner's manifest step over bundles the node has already registered.
//!
//! Registrations themselves are read and validated in one place, the node
//! runtime's `BundleBootstrapLoader`. This module takes the validated
//! registrations it yields and checks each installed bundle's signed manifest
//! against the tree on disk before it becomes a planner input.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ryeos_engine::trust::TrustStore;

use crate::manifest::{derive_provides_kinds, load_verified_manifest};
use crate::plan::{BundleSource, PlanInput};

/// A registration the node's validator has already accepted.
#[derive(Debug, Clone)]
pub struct RegisteredBundle {
    pub name: String,
    pub registration_path: PathBuf,
    /// The canonical bundle root.
    pub bundle_root: PathBuf,
}

/// Planner inputs for validated registrations.
///
/// For each, the bundle's `.ryeos/manifest.yaml` must be a regular, signed,
/// trusted file whose `provides_kinds` equals the kinds the tree provides. A
/// manifest signed by a retired signer loads only when it is content the node
/// held when that signer was retired. A node that trusts a known-public key
/// while any of those manifests verifies under an official publisher key is
/// mixed and is refused (`known_public_trust_in_mixed_node`).
pub fn plan_inputs_from_registrations(
    registrations: &[RegisteredBundle],
    trust_store: &TrustStore,
) -> Result<Vec<PlanInput>> {
    let mut inputs = Vec::with_capacity(registrations.len());
    let mut verifying = Vec::with_capacity(registrations.len());
    for registration in registrations {
        let signer = verify_installed_manifest(
            &registration.name,
            &registration.bundle_root,
            trust_store,
        )
        .with_context(|| format!("verify installed bundle '{}' manifest", registration.name))?;
        verifying.push(signer);
        inputs.push(PlanInput {
            name: registration.name.clone(),
            source: BundleSource::Installed {
                registration_path: registration.registration_path.clone(),
                bundle_root: registration.bundle_root.clone(),
            },
        });
    }
    ryeos_engine::trust::judge_mixed_node(
        trust_store
            .records()
            .map(|record| (record.fingerprint.as_str(), record.status)),
        verifying.iter().map(String::as_str),
    )?;
    Ok(inputs)
}

/// Verify one installed bundle's manifest against its tree; the fingerprint of
/// the key that signed it.
fn verify_installed_manifest(
    name: &str,
    bundle_root: &Path,
    trust_store: &TrustStore,
) -> Result<String> {
    let ai_dir = bundle_root.join(ryeos_engine::AI_DIR);
    let verified = load_verified_manifest(&ai_dir, name, trust_store)?;
    trust_store.refuse_retired_unheld(
        &verified.signer_fingerprint,
        &verified.raw_digest,
        &ai_dir.join("manifest.yaml").display().to_string(),
    )?;
    let signer = verified.signer_fingerprint.clone();
    let manifest = verified.manifest;
    let mut expected_provides = derive_provides_kinds(&ai_dir)?;
    let mut claimed_provides = manifest.provides_kinds.clone();
    expected_provides.sort();
    claimed_provides.sort();
    if claimed_provides != expected_provides {
        bail!(
            "installed bundle '{}' manifest provides_kinds mismatch: manifest declares {:?}, disk provides {:?}",
            name,
            claimed_provides,
            expected_provides
        );
    }
    Ok(signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::Ed25519SigningKey;
    use rand::rngs::OsRng;
    use std::fs;

    struct Layout {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        key: Ed25519SigningKey,
        trust: TrustStore,
    }

    impl Layout {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().to_path_buf();
            let user = root.join("user");
            fs::create_dir_all(&user).unwrap();
            let key = Ed25519SigningKey::generate(&mut OsRng);
            ryeos_engine::test_support::pin_signer(
                &user,
                &key.verifying_key(),
                "test",
                ryeos_engine::trust::SignerRole::Operator,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
            let trust = TrustStore::load_node_registry(&user).unwrap();
            Self {
                _tmp: tmp,
                root,
                key,
                trust,
            }
        }

        fn write_bundle(&self, name: &str) -> RegisteredBundle {
            let bundle = self.root.join("bundles").join(name);
            fs::create_dir_all(bundle.join(".ryeos")).unwrap();
            let manifest = format!(
                "name: {name}\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
            );
            let signed = lillux::signature::sign_content(&manifest, &self.key, "#", None);
            fs::write(bundle.join(".ryeos/manifest.yaml"), signed).unwrap();
            RegisteredBundle {
                name: name.to_string(),
                registration_path: self.root.join(format!("{name}.yaml")),
                bundle_root: bundle.canonicalize().unwrap(),
            }
        }
    }

    fn development_key() -> Ed25519SigningKey {
        lillux::crypto::load_signing_key(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.dev-keys/PUBLISHER_DEV.pem")
                .canonicalize()
                .unwrap(),
        )
        .unwrap()
    }

    impl Layout {
        /// A bundle whose manifest is signed by `key`, which need not be the
        /// layout's own.
        fn write_bundle_signed_by(&self, name: &str, key: &Ed25519SigningKey) -> RegisteredBundle {
            let bundle = self.root.join("bundles").join(name);
            fs::create_dir_all(bundle.join(".ryeos")).unwrap();
            let manifest = format!(
                "name: {name}\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
            );
            let signed = lillux::signature::sign_content(&manifest, key, "#", None);
            fs::write(bundle.join(".ryeos/manifest.yaml"), signed).unwrap();
            RegisteredBundle {
                name: name.to_string(),
                registration_path: self.root.join(format!("{name}.yaml")),
                bundle_root: bundle.canonicalize().unwrap(),
            }
        }

        /// The trust store after the development key is pinned as a bundle
        /// publisher beside the layout's own key.
        fn trusting_the_development_key(&self) -> TrustStore {
            let user = self.root.join("user");
            ryeos_engine::test_support::pin_signer(
                &user,
                &development_key().verifying_key(),
                "development",
                ryeos_engine::trust::SignerRole::Publisher,
                ryeos_engine::trust::SignerScope::everywhere(),
            );
            TrustStore::load_node_registry(&user).unwrap()
        }
    }

    fn official(key: &Ed25519SigningKey) -> ryeos_engine::trust::TreatedAsOfficial {
        ryeos_engine::trust::treat_as_official(&lillux::crypto::fingerprint(&key.verifying_key()))
    }

    #[test]
    fn a_node_signed_by_an_official_key_that_trusts_the_development_key_is_refused() {
        let layout = Layout::new();
        let _official = official(&layout.key);
        let trust = layout.trusting_the_development_key();
        let core = layout.write_bundle_signed_by("core", &layout.key);
        let Err(error) = plan_inputs_from_registrations(std::slice::from_ref(&core), &trust) else {
            panic!("a mixed node is refused");
        };
        assert!(
            format!("{error:#}").contains("known_public_trust_in_mixed_node"),
            "{error:#}"
        );
    }

    #[test]
    fn one_development_bundle_among_official_ones_is_still_a_mixed_node() {
        let layout = Layout::new();
        let _official = official(&layout.key);
        let trust = layout.trusting_the_development_key();
        let core = layout.write_bundle_signed_by("core", &layout.key);
        let web = layout.write_bundle_signed_by("web", &development_key());
        assert!(plan_inputs_from_registrations(&[core, web], &trust).is_err());
    }

    #[test]
    fn a_retired_development_key_in_a_mixed_node_loads_its_bundles_and_refuses_a_new_one() {
        use ryeos_engine::trust::{
            RetiredHoldings, SignerRecord, SignerRole, SignerScope, SignerStatus,
        };
        let layout = Layout::new();
        let _official = official(&layout.key);
        let core = layout.write_bundle_signed_by("core", &layout.key);
        let web = layout.write_bundle_signed_by("web", &development_key());
        let dev_fp = lillux::crypto::fingerprint(&development_key().verifying_key());
        // Recorded as retirement records it: every digest that identifies
        // the held manifest.
        let held = ryeos_engine::trust::held_content_digests(
            &fs::read_to_string(web.bundle_root.join(".ryeos/manifest.yaml")).unwrap(),
            &ryeos_engine::contracts::SignatureEnvelope {
                prefix: "#".to_string(),
                suffix: None,
                after_shebang: false,
            },
        );
        let record = |key: &Ed25519SigningKey, label: &str, role, status| {
            let mut record = SignerRecord::new(
                &key.verifying_key(),
                label,
                role,
                SignerScope::everywhere(),
                status,
            );
            record.event = "e".repeat(64);
            record
        };
        let node = Ed25519SigningKey::generate(&mut OsRng);
        let trust = TrustStore::from_registry(
            node.verifying_key(),
            vec![
                record(
                    &layout.key,
                    "official",
                    SignerRole::Publisher,
                    SignerStatus::Active,
                ),
                record(
                    &development_key(),
                    "development",
                    SignerRole::Publisher,
                    SignerStatus::Retired,
                ),
            ],
        )
        .unwrap()
        .with_retired_holdings(RetiredHoldings::new(&dev_fp, held));

        // The development bundle it held loads beside the official one.
        let inputs = plan_inputs_from_registrations(&[core.clone(), web], &trust).unwrap();
        assert_eq!(inputs.len(), 2);

        // A development-signed bundle it never held is refused.
        let fresh = layout.write_bundle_signed_by("fresh", &development_key());
        let error = plan_inputs_from_registrations(&[core, fresh], &trust).unwrap_err();
        assert!(
            format!("{error:#}").contains("trust_signer_retired_unheld"),
            "{error:#}"
        );
    }

    #[test]
    fn a_development_node_with_a_third_party_bundle_loads() {
        let layout = Layout::new();
        let trust = layout.trusting_the_development_key();
        let core = layout.write_bundle_signed_by("core", &development_key());
        let own = layout.write_bundle_signed_by("own", &layout.key);
        let inputs = plan_inputs_from_registrations(&[core, own], &trust).unwrap();
        assert_eq!(inputs.len(), 2);
    }

    #[test]
    fn a_pure_development_node_loads() {
        let layout = Layout::new();
        let trust = layout.trusting_the_development_key();
        let core = layout.write_bundle_signed_by("core", &development_key());
        let web = layout.write_bundle_signed_by("web", &development_key());
        let inputs = plan_inputs_from_registrations(&[core, web], &trust).unwrap();
        assert_eq!(inputs.len(), 2);
    }

    #[test]
    fn an_official_node_that_never_trusted_the_development_key_loads() {
        let layout = Layout::new();
        let core = layout.write_bundle_signed_by("core", &layout.key);
        assert!(plan_inputs_from_registrations(&[core], &layout.trust).is_ok());
    }

    #[test]
    fn a_signed_manifest_becomes_an_installed_plan_input() {
        let layout = Layout::new();
        let core = layout.write_bundle("core");
        let inputs =
            plan_inputs_from_registrations(std::slice::from_ref(&core), &layout.trust).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].name, "core");
        assert_eq!(inputs[0].source.root_path(), &core.bundle_root);
    }

    #[test]
    fn an_unsigned_manifest_is_refused() {
        let layout = Layout::new();
        let core = layout.write_bundle("core");
        fs::write(
            core.bundle_root.join(".ryeos/manifest.yaml"),
            "name: core\nversion: '1.0'\nprovides_kinds: []\n",
        )
        .unwrap();
        let error = plan_inputs_from_registrations(&[core], &layout.trust).unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
    }

    #[test]
    fn a_symlinked_manifest_is_refused() {
        let layout = Layout::new();
        let core = layout.write_bundle("core");
        let manifest = core.bundle_root.join(".ryeos/manifest.yaml");
        let target = core.bundle_root.join(".ryeos/manifest-real.yaml");
        fs::rename(&manifest, &target).unwrap();
        lillux::tree_entry::test_support::make_symlink(&target, &manifest).unwrap();
        let error = plan_inputs_from_registrations(&[core], &layout.trust).unwrap_err();
        assert!(format!("{error:#}").contains("regular"), "{error:#}");
    }

    #[test]
    fn a_manifest_that_misdeclares_the_provided_kinds_is_refused() {
        let layout = Layout::new();
        let core = layout.write_bundle("core");
        let schema_dir = core.bundle_root.join(".ryeos/node/engine/kinds/extra");
        fs::create_dir_all(&schema_dir).unwrap();
        fs::write(
            schema_dir.join("extra.kind-schema.yaml"),
            "kind: config\ndirectory: extra\nextensions: []\n",
        )
        .unwrap();
        let error = plan_inputs_from_registrations(&[core], &layout.trust).unwrap_err();
        assert!(
            format!("{error:#}").contains("provides_kinds mismatch"),
            "{error:#}"
        );
    }
}
