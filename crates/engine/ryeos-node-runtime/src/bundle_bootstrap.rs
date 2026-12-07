//! Trusted flat bundle-registration bootstrap, independent of App services.

use crate::node_config_source::{
    BundleRecord, NodeItemContext, check_bundle_collisions, scan_yaml_files, verify_and_parse,
};
use anyhow::{Context, Result, bail};
use ryeos_engine::trust::TrustStore;
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

pub const BUNDLE_REGISTRATIONS_MISSING: &str = "bundle_registrations_missing";
pub const BUNDLE_REGISTRATIONS_EMPTY: &str = "bundle_registrations_empty";
pub const BUNDLE_REGISTRATION_NOT_NODE_SIGNED: &str = "bundle_registration_not_node_signed";
pub const BUNDLE_REGISTRATION_ENTRY_REFUSED: &str = "bundle_registration_entry_refused";
pub const BUNDLE_REGISTRATION_COLLISION: &str = "bundle_registration_collision";
/// A bundle left out of the load because a signer in its tree has no
/// standing for what it signed: the registry revoked the key, or a pinned
/// principal record revoked it without vouching for that exact content.
pub const BUNDLE_SIGNER_REVOKED: &str = "bundle_signer_revoked";

/// A refusal of the node's bundle registrations, carrying a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleRegistrationRefusal {
    pub code: &'static str,
    pub message: String,
}

/// The signer behind a [`BUNDLE_SIGNER_REVOKED`] skip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedSigner {
    pub fingerprint: String,
    pub standing_code: &'static str,
}

impl BundleRegistrationRefusal {
    fn error(code: &'static str, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code,
            message: message.into(),
        })
    }

    /// The refusal in an error's chain, if there is one.
    pub fn find(error: &anyhow::Error) -> Option<&BundleRegistrationRefusal> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for BundleRegistrationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BundleRegistrationRefusal {}

/// The fingerprints that signed each registered bundle's manifest, read from
/// the signature header of every verified registration, laned bundles and
/// bundles the start audit skips included: a skipped bundle can be loaded again
/// later without another trust check, so its signer counts. Only a node with no
/// registration (`bundle_registrations_empty`) has no installed signer; any
/// other registration refusal, and any manifest that cannot be read or whose
/// signature header does not parse, is an error the caller refuses on.
pub fn installed_bundle_signer_fingerprints(
    app_root: &Path,
    trust_store: &TrustStore,
) -> Result<Vec<String>> {
    let records = match (BundleBootstrapLoader {
        app_root,
        trust_store,
    })
    .load_registrations()
    {
        Ok(records) => records,
        Err(error)
            if BundleRegistrationRefusal::find(&error)
                .is_some_and(|refusal| refusal.code == BUNDLE_REGISTRATIONS_EMPTY) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error.context("read the node's bundle registrations")),
    };
    let envelope = ryeos_engine::contracts::SignatureEnvelope {
        prefix: "#".into(),
        suffix: None,
        after_shebang: false,
    };
    records
        .iter()
        .map(|record| {
            let manifest = record.path.join(ryeos_engine::AI_DIR).join("manifest.yaml");
            let raw = std::fs::read_to_string(&manifest).with_context(|| {
                format!(
                    "read bundle '{}' manifest {}",
                    record.name,
                    manifest.display()
                )
            })?;
            ryeos_engine::item_resolution::parse_signature_header(&raw, &envelope)
                .map(|header| header.signer_fingerprint)
                .with_context(|| {
                    format!(
                        "bundle '{}' manifest {} has no signature header",
                        record.name,
                        manifest.display()
                    )
                })
        })
        .collect()
}

/// Judge a node's trust store against the signers of its registered bundles:
/// a known-public key still trusted beside a bundle signed by an official
/// publisher key is a mixed node (`known_public_trust_in_mixed_node`).
/// `also_held` adds a key about to be pinned, as active. A node that holds no
/// known-public key that could load anything has nothing to judge; one that
/// does, and whose bundle signers cannot all be read, is refused
/// (`known_public_trust_unjudgeable`), never passed.
pub fn judge_installed_node(
    app_root: &Path,
    trust_store: &TrustStore,
    also_held: Option<&str>,
) -> Result<()> {
    let held: Vec<(String, ryeos_engine::trust::SignerStatus)> = trust_store
        .records()
        .map(|record| (record.fingerprint.clone(), record.status))
        .chain(also_held.map(|fingerprint| {
            (
                fingerprint.to_owned(),
                ryeos_engine::trust::SignerStatus::Active,
            )
        }))
        .collect();
    let holds_known_public = held.iter().any(|(fingerprint, status)| {
        ryeos_engine::trust::is_known_public(fingerprint)
            && *status != ryeos_engine::trust::SignerStatus::Revoked
    });
    if !holds_known_public {
        return Ok(());
    }
    let verifying =
        installed_bundle_signer_fingerprints(app_root, trust_store).map_err(|error| {
            anyhow::Error::new(ryeos_engine::trust::KnownPublicTrustUnjudgeable {
                reason: format!("{error:#}"),
            })
        })?;
    ryeos_engine::trust::judge_mixed_node(
        held.iter()
            .map(|(fingerprint, status)| (fingerprint.as_str(), *status)),
        verifying.iter().map(String::as_str),
    )?;
    Ok(())
}

pub struct BundleBootstrapLoader<'a> {
    pub app_root: &'a Path,
    pub trust_store: &'a TrustStore,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBundleRecord {
    kind: String,
    path: std::path::PathBuf,
    #[serde(default)]
    lane: Option<ryeos_engine::trust::BundleLane>,
    publisher_fingerprint: String,
    manifest_digest: String,
    files: std::collections::BTreeMap<String, String>,
}

pub fn parse_bundle(ctx: &NodeItemContext, body: &Value) -> Result<BundleRecord> {
    let raw: RawBundleRecord =
        serde_json::from_value(body.clone()).context("failed to parse bundle record")?;
    if raw.kind != "node" {
        bail!(
            "bundle '{}' declares kind {:?}, expected kind 'node'",
            ctx.id,
            raw.kind
        );
    }

    if !raw.path.is_absolute() {
        bail!(
            "bundle '{}' path must be absolute, got: {}",
            ctx.id,
            raw.path.display()
        );
    }

    if let Some(lane) = &raw.lane {
        lane.validate_shape()
            .map_err(|error| anyhow::anyhow!("bundle '{}' has an invalid lane: {error}", ctx.id))?;
    }

    if raw.files.get(crate::bundle_tree::MANIFEST_PATH) != Some(&raw.manifest_digest) {
        bail!(
            "bundle '{}' registers a manifest digest that is not its manifest file's entry",
            ctx.id
        );
    }
    if let Some(lane) = &raw.lane
        && lane.publisher_fingerprint != raw.publisher_fingerprint
    {
        bail!(
            "bundle_registration_publisher_mismatch: bundle '{}' names publisher {} in its lane and {} as its manifest signer",
            ctx.id,
            lane.publisher_fingerprint,
            raw.publisher_fingerprint
        );
    }

    Ok(BundleRecord {
        name: ctx.id.clone(),
        lane: raw.lane,
        path: raw.path,
        publisher_fingerprint: raw.publisher_fingerprint,
        manifest_digest: raw.manifest_digest,
        files: raw.files,
        source_file: std::path::PathBuf::new(),
    })
}

/// A bundle the loader left out: a laned one that no longer passes what this
/// node admits from the publication lane, or any bundle with a signer that has
/// lost standing ([`BUNDLE_SIGNER_REVOKED`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedLaneBundle {
    pub name: String,
    /// The stable refusal code.
    pub code: &'static str,
    pub message: String,
    /// For a bundle left out over a signer without standing: that signer's
    /// fingerprint and the standing refusal's code (`signer_revoked` when the
    /// registry revoked the key, `principal_key_revoked` when a principal
    /// record did). `None` for any other reason.
    pub signer: Option<SkippedSigner>,
}

impl<'a> BundleBootstrapLoader<'a> {
    /// Phase 1: load only the `bundles` section to determine effective bundle roots.
    ///
    /// Scans `<app_root>/.ryeos/node/bundles/` (flat only — no recursion).
    /// Uses minimal bootstrap verifier (signature + hash, no full engine).
    pub fn load_bundle_section(&self) -> Result<Vec<BundleRecord>> {
        self.load_bundle_section_reporting_skipped()
            .map(|(records, _)| records)
    }

    /// As [`Self::load_bundle_section`], and also the bundles that were left
    /// out. A bundle whose manifest or any item is signed by a key without
    /// standing for that exact content is not loaded, whether native or
    /// laned. A laned bundle is also checked against the node's kind registry
    /// (built from the remaining native bundles) and its `publication_lane`
    /// policy. A bundle left out is logged at error level and reported here;
    /// it contributes nothing to the node and never stops the node from
    /// loading the others.
    pub fn load_bundle_section_reporting_skipped(
        &self,
    ) -> Result<(Vec<BundleRecord>, Vec<SkippedLaneBundle>)> {
        let records = self.load_registrations()?;
        let (records, mut skipped) = self.audit_tree_binding(records)?;
        let (records, audit_skipped) = self.audit_installed_bundles(records);
        skipped.extend(audit_skipped);
        if records.is_empty() {
            return Err(BundleRegistrationRefusal::error(
                BUNDLE_REGISTRATIONS_EMPTY,
                "no bundle registration remains after the publication-lane audit",
            ));
        }

        Ok((records, skipped))
    }

    /// Every verified registration, laned ones included, with no lane audit.
    ///
    /// This is the read for a question about what a name is registered as: a
    /// laned bundle that no longer passes its audit is not loaded by the node,
    /// but it is still registered, still holds its name, and is still laned.
    /// Replacement and name guards read here, never through the audit.
    pub fn load_registrations(&self) -> Result<Vec<BundleRecord>> {
        let mut records: Vec<BundleRecord> = Vec::new();

        let node_dir = self
            .app_root
            .join(ryeos_engine::AI_DIR)
            .join("node")
            .join("bundles");
        // A node always holds at least one registration (core), so a missing
        // directory or an empty one is a refusal, never an empty set.
        if matches!(
            std::fs::symlink_metadata(&node_dir),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            return Err(BundleRegistrationRefusal::error(
                BUNDLE_REGISTRATIONS_MISSING,
                format!(
                    "the node's bundle registration directory {} does not exist",
                    node_dir.display()
                ),
            ));
        }
        // Bundles use one exact flat YAML namespace. Any directory, symlink,
        // special file, or non-YAML entry is refused.
        let files = scan_yaml_files(&node_dir, false).map_err(|error| {
            BundleRegistrationRefusal::error(
                BUNDLE_REGISTRATION_ENTRY_REFUSED,
                format!("{error:#}"),
            )
        })?;
        if files.is_empty() {
            return Err(BundleRegistrationRefusal::error(
                BUNDLE_REGISTRATIONS_EMPTY,
                format!(
                    "the node's bundle registration directory {} holds no registration",
                    node_dir.display()
                ),
            ));
        }
        // Registrations are node state, written only with the node key
        // (`bundle_transaction`). A registration signed by any other pinned
        // key, a publisher's included, is refused.
        let node_fingerprint = crate::identity::node_identity_fingerprint(self.app_root)?;
        for path in files {
            let verified = verify_and_parse(&path, &node_dir, "bundles", self.trust_store)?;
            ryeos_engine::trust::require_document_signer(
                verified.path(),
                verified.signer_fingerprint(),
                &node_fingerprint,
                "node",
                "bundle registrations are written only by the node's own `ryeos bundle install`: remove the file and reinstall the bundle",
            )
            .map_err(|error| {
                BundleRegistrationRefusal::error(
                    BUNDLE_REGISTRATION_NOT_NODE_SIGNED,
                    format!("{error:#}"),
                )
            })?;

            let mut record =
                parse_bundle(verified.context(), verified.body()).with_context(|| {
                    format!(
                        "failed to parse bundle record {}",
                        verified.path().display()
                    )
                })?;
            record.source_file = verified.path().to_path_buf();

            // Validate path: canonicalize, must exist as directory
            if !record.path.is_dir() {
                bail!(
                    "bundle '{}' path '{}' does not exist or is not a directory (declared in {})",
                    record.name,
                    record.path.display(),
                    record.source_file.display()
                );
            }

            let canonical = record.path.canonicalize().with_context(|| {
                format!(
                    "failed to canonicalize bundle '{}' path '{}'",
                    record.name,
                    record.path.display()
                )
            })?;
            record.path = canonical;

            records.push(record);
        }

        // Collision detection: by canonical path AND by name (fail-closed)
        check_bundle_collisions(&records).map_err(|error| {
            BundleRegistrationRefusal::error(BUNDLE_REGISTRATION_COLLISION, format!("{error:#}"))
        })?;
        Ok(records)
    }

    /// Hold every registered tree to its registration: the files under the
    /// bundle root are exactly the registered ones, byte for byte, whoever
    /// signed them. A native bundle that fails refuses the start; a laned one
    /// is left out and reported.
    fn audit_tree_binding(
        &self,
        records: Vec<BundleRecord>,
    ) -> Result<(Vec<BundleRecord>, Vec<SkippedLaneBundle>)> {
        let mut kept = Vec::with_capacity(records.len());
        let mut skipped = Vec::new();
        for record in records {
            let outcome = crate::bundle_tree::tree_file_digests(&record.path)
                .map_err(|error| {
                    crate::bundle_tree::TreeMismatch::find(&error).unwrap_or(
                        crate::bundle_tree::TreeMismatch {
                            code: crate::bundle_tree::BUNDLE_TREE_UNREADABLE,
                            path: format!("{error:#}"),
                        },
                    )
                })
                .and_then(|walked| crate::bundle_tree::compare_tree(&record.files, &walked));
            let Err(mismatch) = outcome else {
                kept.push(record);
                continue;
            };
            let message = format!(
                "bundle '{}' does not match its registration at {}: {}; reinstall the bundle",
                record.name, mismatch.path, mismatch.code
            );
            if record.lane.is_none() {
                return Err(BundleRegistrationRefusal::error(mismatch.code, message));
            }
            tracing::error!(
                bundle = %record.name,
                code = mismatch.code,
                error = %message,
                "a publication-lane bundle's tree does not match its registration; it is not loaded"
            );
            skipped.push(SkippedLaneBundle {
                name: record.name.clone(),
                code: mismatch.code,
                message,
                signer: None,
            });
        }
        Ok((kept, skipped))
    }

    /// Leave out every bundle with a signer that has lost standing, then
    /// check the laned ones that remain; report what was left out.
    fn audit_installed_bundles(
        &self,
        records: Vec<BundleRecord>,
    ) -> (Vec<BundleRecord>, Vec<SkippedLaneBundle>) {
        let mut skipped = Vec::new();
        let mut standing = Vec::with_capacity(records.len());
        for record in records {
            match ryeos_bundle::signer_standing::audit_tree_signers(&record.path, self.trust_store)
            {
                Ok(()) => standing.push(record),
                Err(refusal) => {
                    let message = refusal.to_string();
                    tracing::error!(
                        bundle = %record.name,
                        code = BUNDLE_SIGNER_REVOKED,
                        error = %message,
                        "a signer of this bundle has lost standing; the bundle is not loaded"
                    );
                    skipped.push(SkippedLaneBundle {
                        name: record.name.clone(),
                        code: BUNDLE_SIGNER_REVOKED,
                        message,
                        signer: Some(SkippedSigner {
                            fingerprint: refusal.fingerprint.clone(),
                            standing_code: refusal.code(),
                        }),
                    });
                }
            }
        }
        let records = standing;
        if records.iter().all(|record| record.lane.is_none()) {
            return (records, skipped);
        }
        let schema_roots: Vec<_> = records
            .iter()
            .filter(|record| record.lane.is_none())
            .map(|record| {
                record
                    .path
                    .join(ryeos_engine::AI_DIR)
                    .join(ryeos_engine::KIND_SCHEMAS_DIR)
            })
            .filter(|dir| dir.is_dir())
            .collect();
        let context = ryeos_engine::kind_registry::KindRegistry::load_base(
            &schema_roots,
            self.trust_store,
        )
        .map_err(|error| format!("the native kind schemas could not be loaded: {error}"))
        .and_then(|kinds| {
            let table = crate::node_policy::NodePolicyTable::new();
            crate::node_policy::load_snapshot(self.app_root, self.trust_store, &table)
                .and_then(|snapshot| {
                    snapshot
                        .require::<crate::node_policy::sections::publication_lane::PublicationLanePolicy>()
                        .cloned()
                })
                .map(|policy| (kinds, policy))
                .map_err(|error| format!("the publication_lane policy is unavailable: {error:#}"))
        });
        let mut kept = Vec::with_capacity(records.len());
        for record in records {
            if record.lane.is_none() {
                kept.push(record);
                continue;
            }
            let (code, message) = match &context {
                Ok((kinds, policy)) => {
                    match ryeos_bundle::lane::audit_installed_lane_bundle(
                        &record.path,
                        &record.name,
                        kinds,
                        &policy.grants_for(&record.name),
                    ) {
                        Ok(()) => {
                            kept.push(record);
                            continue;
                        }
                        Err(refusal) => (refusal.code(), refusal.to_string()),
                    }
                }
                Err(detail) => ("publication_lane_policy_unavailable", detail.clone()),
            };
            tracing::error!(
                bundle = %record.name,
                code,
                error = %message,
                "a publication-lane bundle does not pass what this node admits; it is not loaded"
            );
            skipped.push(SkippedLaneBundle {
                name: record.name.clone(),
                code,
                message,
                signer: None,
            });
        }
        (kept, skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A node root with an identity, a publisher key, and a trust store
    /// pinning both.
    struct Node {
        root: tempfile::TempDir,
        identity: crate::identity::NodeIdentity,
        publisher: lillux::crypto::SigningKey,
        trust: TrustStore,
    }

    impl Node {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join(".ryeos/node/identity")).unwrap();
            let identity = crate::identity::NodeIdentity::create(
                &root.path().join(".ryeos/node/identity/private_key.pem"),
            )
            .unwrap();
            let publisher = lillux::crypto::SigningKey::generate(&mut rand::rngs::OsRng);
            let trust = TrustStore::from_signers(vec![
                ryeos_engine::trust::TrustedSigner {
                    fingerprint: identity.fingerprint().to_owned(),
                    verifying_key: identity.signing_key().verifying_key(),
                    label: None,
                },
                ryeos_engine::trust::TrustedSigner {
                    fingerprint: lillux::crypto::fingerprint(&publisher.verifying_key()),
                    verifying_key: publisher.verifying_key(),
                    label: None,
                },
            ]);
            Self {
                root,
                identity,
                publisher,
                trust,
            }
        }

        fn registrations(&self) -> PathBuf {
            self.root.path().join(".ryeos/node/bundles")
        }

        fn bundle_dir(&self, name: &str) -> PathBuf {
            let dir = self.root.path().join(".ryeos/bundles").join(name);
            std::fs::create_dir_all(dir.join(".ryeos")).unwrap();
            // A registered bundle holds a signed manifest, whose signer and
            // digest its registration records.
            std::fs::write(
                dir.join(".ryeos/manifest.yaml"),
                lillux::signature::sign_content(
                    &format!("name: {name}\n"),
                    &self.publisher,
                    "#",
                    None,
                ),
            )
            .unwrap();
            dir
        }

        fn register_signed_by(&self, name: &str, bundle: &Path, key: &lillux::crypto::SigningKey) {
            std::fs::create_dir_all(self.registrations()).unwrap();
            let body = crate::bundle_tree::registration_body(bundle).unwrap();
            let yaml = serde_yaml::to_string(&body).unwrap();
            std::fs::write(
                self.registrations().join(format!("{name}.yaml")),
                lillux::signature::sign_content(&yaml, key, "#", None),
            )
            .unwrap();
        }

        fn register(&self, name: &str) {
            let bundle = self.bundle_dir(name);
            self.register_signed_by(name, &bundle, self.identity.signing_key());
        }

        fn loader(&self) -> BundleBootstrapLoader<'_> {
            BundleBootstrapLoader {
                app_root: self.root.path(),
                trust_store: &self.trust,
            }
        }

        /// The refusal code each load path gives for the node as it is.
        fn refusal_codes(&self) -> [&'static str; 2] {
            let loader = self.loader();
            [
                loader.load_registrations().unwrap_err(),
                loader.load_bundle_section().unwrap_err(),
            ]
            .map(|error| {
                BundleRegistrationRefusal::find(&error)
                    .unwrap_or_else(|| panic!("no typed refusal in {error:#}"))
                    .code
            })
        }
    }

    fn development_key() -> lillux::crypto::SigningKey {
        lillux::crypto::load_signing_key(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.dev-keys/PUBLISHER_DEV.pem")
                .canonicalize()
                .unwrap(),
        )
        .unwrap()
    }

    fn sign_manifest(bundle: &Path, key: &lillux::crypto::SigningKey) {
        std::fs::create_dir_all(bundle.join(".ryeos")).unwrap();
        std::fs::write(
            bundle.join(".ryeos/manifest.yaml"),
            lillux::signature::sign_content("name: x\n", key, "#", None),
        )
        .unwrap();
    }

    fn fingerprint_of(key: &lillux::crypto::SigningKey) -> String {
        lillux::crypto::fingerprint(&key.verifying_key())
    }

    #[test]
    fn installed_signers_are_read_from_the_manifest_headers() {
        let node = Node::new();
        sign_manifest(&node.bundle_dir("core"), &node.publisher);
        node.register("core");
        sign_manifest(&node.bundle_dir("web"), &development_key());
        node.register("web");
        let mut signers =
            installed_bundle_signer_fingerprints(node.root.path(), &node.trust).unwrap();
        signers.sort();
        let mut expected = vec![
            fingerprint_of(&node.publisher),
            fingerprint_of(&development_key()),
        ];
        expected.sort();
        assert_eq!(signers, expected);
    }

    fn dev_fingerprint() -> String {
        fingerprint_of(&development_key())
    }

    fn unjudgeable(result: Result<()>) -> bool {
        result.is_err_and(|error| {
            error.chain().any(|cause| {
                cause
                    .downcast_ref::<ryeos_engine::trust::KnownPublicTrustUnjudgeable>()
                    .is_some()
            })
        })
    }

    fn mixed(result: Result<()>) -> Option<ryeos_engine::trust::KnownPublicTrustRefused> {
        let error = result.err()?;
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ryeos_engine::trust::KnownPublicTrustRefused>())
            .cloned()
    }

    #[test]
    fn an_empty_registration_directory_has_no_installed_signers() {
        let node = Node::new();
        std::fs::create_dir_all(node.registrations()).unwrap();
        assert!(
            installed_bundle_signer_fingerprints(node.root.path(), &node.trust)
                .unwrap()
                .is_empty()
        );
        assert!(
            judge_installed_node(node.root.path(), &node.trust, Some(&dev_fingerprint())).is_ok()
        );
    }

    #[test]
    fn a_missing_registration_directory_refuses_a_known_public_pin_and_nothing_else() {
        let node = Node::new();
        assert!(installed_bundle_signer_fingerprints(node.root.path(), &node.trust).is_err());
        assert!(unjudgeable(judge_installed_node(
            node.root.path(),
            &node.trust,
            Some(&dev_fingerprint())
        )));
        assert!(
            judge_installed_node(node.root.path(), &node.trust, None).is_ok(),
            "without a known-public key there is nothing to judge"
        );
    }

    #[test]
    fn a_broken_registration_beside_an_official_bundle_refuses_a_known_public_pin() {
        let node = Node::new();
        let _official = ryeos_engine::trust::treat_as_official(&fingerprint_of(&node.publisher));
        sign_manifest(&node.bundle_dir("core"), &node.publisher);
        node.register("core");
        std::fs::write(node.registrations().join("broken.yaml"), "not signed\n").unwrap();
        assert!(unjudgeable(judge_installed_node(
            node.root.path(),
            &node.trust,
            Some(&dev_fingerprint())
        )));
    }

    #[test]
    fn an_unreadable_bundle_manifest_refuses_a_known_public_pin() {
        let node = Node::new();
        sign_manifest(&node.bundle_dir("core"), &development_key());
        node.register("core");
        node.bundle_dir("gone");
        node.register("gone");
        assert!(unjudgeable(judge_installed_node(
            node.root.path(),
            &node.trust,
            Some(&dev_fingerprint())
        )));
    }

    #[test]
    fn an_unsigned_bundle_manifest_refuses_a_known_public_pin() {
        let node = Node::new();
        sign_manifest(&node.bundle_dir("core"), &development_key());
        node.register("core");
        let bare = node.bundle_dir("bare");
        std::fs::create_dir_all(bare.join(".ryeos")).unwrap();
        std::fs::write(bare.join(".ryeos/manifest.yaml"), "name: bare\n").unwrap();
        node.register("bare");
        assert!(unjudgeable(judge_installed_node(
            node.root.path(),
            &node.trust,
            Some(&dev_fingerprint())
        )));
    }

    #[test]
    fn an_official_signed_bundle_the_audit_skips_still_counts() {
        let node = Node::new();
        let _official = ryeos_engine::trust::treat_as_official(&publisher_fingerprint(&node));
        sign_manifest(&node.bundle_dir("core"), &development_key());
        node.register("core");
        let demo = publisher_bundle(&node, "demo", &"a".repeat(64), &"b".repeat(64));
        node.register_signed_by("demo", &demo, node.identity.signing_key());
        let store = registry_store(&node, SignerStatus::Revoked);
        let (_, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert_eq!(skipped.len(), 1, "the publisher's bundle is skipped");
        let refused = mixed(judge_installed_node(
            node.root.path(),
            &store,
            Some(&dev_fingerprint()),
        ))
        .expect("the skipped official bundle makes the node mixed");
        assert_eq!(refused.official_signer, publisher_fingerprint(&node));
    }

    #[test]
    fn pinning_the_development_key_beside_an_official_signed_bundle_is_refused() {
        let node = Node::new();
        let _official = ryeos_engine::trust::treat_as_official(&fingerprint_of(&node.publisher));
        sign_manifest(&node.bundle_dir("core"), &node.publisher);
        node.register("core");
        let refused = mixed(judge_installed_node(
            node.root.path(),
            &node.trust,
            Some(&fingerprint_of(&development_key())),
        ))
        .expect("refused as mixed");
        assert_eq!(refused.code(), "known_public_trust_in_mixed_node");
        assert_eq!(refused.official_signer, fingerprint_of(&node.publisher));
        assert!(
            judge_installed_node(node.root.path(), &node.trust, None).is_ok(),
            "without the development key held there is nothing to refuse"
        );
    }

    #[test]
    fn one_development_bundle_among_official_ones_still_makes_the_node_mixed() {
        let node = Node::new();
        let _official = ryeos_engine::trust::treat_as_official(&fingerprint_of(&node.publisher));
        sign_manifest(&node.bundle_dir("core"), &node.publisher);
        node.register("core");
        sign_manifest(&node.bundle_dir("web"), &development_key());
        node.register("web");
        assert!(
            judge_installed_node(
                node.root.path(),
                &node.trust,
                Some(&fingerprint_of(&development_key()))
            )
            .is_err()
        );
    }

    #[test]
    fn pinning_the_development_key_beside_a_third_party_bundle_passes() {
        let node = Node::new();
        sign_manifest(&node.bundle_dir("core"), &development_key());
        node.register("core");
        sign_manifest(&node.bundle_dir("own"), &node.publisher);
        node.register("own");
        assert!(
            judge_installed_node(
                node.root.path(),
                &node.trust,
                Some(&fingerprint_of(&development_key()))
            )
            .is_ok()
        );
    }

    #[test]
    fn pinning_the_development_key_on_an_all_development_node_passes() {
        let node = Node::new();
        sign_manifest(&node.bundle_dir("core"), &development_key());
        node.register("core");
        sign_manifest(&node.bundle_dir("web"), &development_key());
        node.register("web");
        assert!(
            judge_installed_node(
                node.root.path(),
                &node.trust,
                Some(&fingerprint_of(&development_key()))
            )
            .is_ok()
        );
    }

    #[test]
    fn a_node_signed_registration_loads() {
        let node = Node::new();
        node.register("core");
        let loaded = node.loader().load_bundle_section().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "core");
    }

    #[test]
    fn a_publisher_signed_registration_is_refused() {
        let node = Node::new();
        let bundle = node.bundle_dir("core");
        node.register_signed_by("core", &bundle, &node.publisher);
        assert_eq!(
            node.refusal_codes(),
            [BUNDLE_REGISTRATION_NOT_NODE_SIGNED; 2]
        );
    }

    #[test]
    fn a_non_yaml_entry_is_refused() {
        let node = Node::new();
        node.register("core");
        std::fs::write(node.registrations().join("notes.txt"), b"x").unwrap();
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATION_ENTRY_REFUSED; 2]);
    }

    #[test]
    fn a_directory_entry_is_refused() {
        let node = Node::new();
        node.register("core");
        std::fs::create_dir_all(node.registrations().join("nested")).unwrap();
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATION_ENTRY_REFUSED; 2]);
    }

    #[test]
    fn a_symlinked_registration_is_refused() {
        let node = Node::new();
        node.register("core");
        lillux::tree_entry::test_support::make_symlink(
            &node.registrations().join("core.yaml"),
            &node.registrations().join("alias.yaml"),
        )
        .unwrap();
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATION_ENTRY_REFUSED; 2]);
    }

    #[test]
    fn two_registrations_of_one_bundle_collide() {
        let node = Node::new();
        let bundle = node.bundle_dir("core");
        node.register_signed_by("core", &bundle, node.identity.signing_key());
        node.register_signed_by("alias", &bundle, node.identity.signing_key());
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATION_COLLISION; 2]);
    }

    #[test]
    fn a_missing_directory_is_refused() {
        let node = Node::new();
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATIONS_MISSING; 2]);
    }

    #[test]
    fn an_empty_directory_is_refused() {
        let node = Node::new();
        std::fs::create_dir_all(node.registrations()).unwrap();
        assert_eq!(node.refusal_codes(), [BUNDLE_REGISTRATIONS_EMPTY; 2]);
    }

    fn ctx() -> NodeItemContext {
        NodeItemContext {
            section: "bundles".to_string(),
            id: "pulled".to_string(),
            stem: "pulled".to_string(),
            rel_path: PathBuf::from("pulled.yaml"),
            source_file: PathBuf::from("/app/.ryeos/node/bundles/pulled.yaml"),
            signer_fingerprint: "f".repeat(64),
        }
    }

    fn lane_value() -> Value {
        serde_json::to_value(ryeos_engine::trust::BundleLane::publication(
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "1.0.0",
        ))
        .unwrap()
    }

    /// A registration body naming `/b` with a binding that parses.
    fn bound_body() -> Value {
        let manifest = "d".repeat(64);
        serde_json::json!({
            "kind": "node",
            "path": "/b",
            "publisher_fingerprint": "a".repeat(64),
            "manifest_digest": manifest,
            "files": { ".ryeos/manifest.yaml": manifest },
        })
    }

    #[test]
    fn registration_without_a_lane_parses_with_none() {
        let record = parse_bundle(&ctx(), &bound_body()).unwrap();
        assert!(record.lane.is_none());
        assert_eq!(record.publisher_fingerprint, "a".repeat(64));
        assert_eq!(record.files.len(), 1);
    }

    #[test]
    fn registration_lane_is_carried_into_the_record() {
        let mut body = bound_body();
        body["lane"] = lane_value();
        let record = parse_bundle(&ctx(), &body).unwrap();
        assert_eq!(record.lane.unwrap().name, "publication");
    }

    #[test]
    fn registration_with_a_malformed_lane_is_refused() {
        let mut lane = lane_value();
        lane["record_hash"] = serde_json::json!("not-hex");
        let mut body = bound_body();
        body["lane"] = lane;
        let error = parse_bundle(&ctx(), &body).unwrap_err();
        assert!(format!("{error:#}").contains("record_hash"), "{error:#}");
    }

    #[test]
    fn a_registration_without_its_binding_is_refused() {
        for field in ["publisher_fingerprint", "manifest_digest", "files"] {
            let mut body = bound_body();
            body.as_object_mut().unwrap().remove(field);
            let error = parse_bundle(&ctx(), &body).unwrap_err();
            assert!(format!("{error:#}").contains(field), "{field}: {error:#}");
        }
    }

    #[test]
    fn a_manifest_digest_that_is_not_the_manifest_files_entry_is_refused() {
        let mut body = bound_body();
        body["manifest_digest"] = serde_json::json!("e".repeat(64));
        let error = parse_bundle(&ctx(), &body).unwrap_err();
        assert!(
            format!("{error:#}").contains("manifest digest"),
            "{error:#}"
        );
    }

    #[test]
    fn a_lane_whose_publisher_is_not_the_manifest_signer_is_refused() {
        let mut body = bound_body();
        body["lane"] = lane_value();
        body["publisher_fingerprint"] = serde_json::json!("9".repeat(64));
        let error = parse_bundle(&ctx(), &body).unwrap_err();
        assert!(
            format!("{error:#}").contains("bundle_registration_publisher_mismatch"),
            "{error:#}"
        );
    }

    #[test]
    fn a_planted_a_changed_and_a_removed_file_each_refuse_a_native_start() {
        let node = Node::new();
        node.register("core");
        let core = node.root.path().join(".ryeos/bundles/core");
        std::fs::write(core.join("kept.txt"), b"kept").unwrap();
        node.register_signed_by("core", &core, node.identity.signing_key());
        assert!(node.loader().load_bundle_section().is_ok());

        // Signed by an active trusted publisher, but nobody registered it.
        std::fs::write(core.join("planted.py"), b"planted").unwrap();
        let error = node.loader().load_bundle_section().unwrap_err();
        assert_eq!(
            BundleRegistrationRefusal::find(&error).unwrap().code,
            crate::bundle_tree::BUNDLE_TREE_FILE_UNREGISTERED
        );
        std::fs::remove_file(core.join("planted.py")).unwrap();

        std::fs::write(core.join("kept.txt"), b"changed").unwrap();
        let error = node.loader().load_bundle_section().unwrap_err();
        assert_eq!(
            BundleRegistrationRefusal::find(&error).unwrap().code,
            crate::bundle_tree::BUNDLE_TREE_FILE_CHANGED
        );
        std::fs::write(core.join("kept.txt"), b"kept").unwrap();

        std::fs::remove_file(core.join("kept.txt")).unwrap();
        let error = node.loader().load_bundle_section().unwrap_err();
        assert_eq!(
            BundleRegistrationRefusal::find(&error).unwrap().code,
            crate::bundle_tree::BUNDLE_TREE_FILE_MISSING
        );
    }

    #[test]
    fn a_laned_bundle_with_a_planted_file_is_skipped_while_the_node_loads_the_rest() {
        let node = Node::new();
        node.register("core");
        let pulled = node.bundle_dir("pulled");
        let mut body = crate::bundle_tree::registration_body(&pulled).unwrap();
        body["publisher_fingerprint"] = lane_value()["publisher_fingerprint"].clone();
        body["lane"] = lane_value();
        let yaml = serde_yaml::to_string(&body).unwrap();
        std::fs::write(
            node.registrations().join("pulled.yaml"),
            lillux::signature::sign_content(&yaml, node.identity.signing_key(), "#", None),
        )
        .unwrap();
        std::fs::write(pulled.join("planted.py"), b"planted").unwrap();

        let (loaded, skipped) = node
            .loader()
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert_eq!(
            loaded.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["core"]
        );
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].name, "pulled");
        assert_eq!(
            skipped[0].code,
            crate::bundle_tree::BUNDLE_TREE_FILE_UNREGISTERED
        );
    }

    // ── Signer standing at load ─────────────────────────────────────

    use ryeos_engine::trust::{
        PrincipalEventKind, PrincipalPinEntry, SignerRecord, SignerRole, SignerScope, SignerStatus,
        principal_record_vouching_for_tests,
    };

    fn publisher_fingerprint(node: &Node) -> String {
        lillux::crypto::fingerprint(&node.publisher.verifying_key())
    }

    fn publisher_record(node: &Node, status: SignerStatus) -> SignerRecord {
        SignerRecord::new(
            &node.publisher.verifying_key(),
            "demo-publisher",
            SignerRole::Publisher,
            SignerScope::publisher_default(),
            status,
        )
    }

    /// The node key plus a publisher the registry holds with `status`.
    fn registry_store(node: &Node, status: SignerStatus) -> TrustStore {
        TrustStore::from_registry(
            node.identity.signing_key().verifying_key(),
            vec![publisher_record(node, status)],
        )
        .unwrap()
    }

    /// An active registry publisher whose key a pinned principal record
    /// revoked, the record vouching for `vouched` (sorted, unique).
    fn record_revoked_store(node: &Node, vouched: &[String]) -> TrustStore {
        let root = lillux::crypto::SigningKey::from_bytes(&[31; 32]);
        let mut events = vec![
            (PrincipalEventKind::AddKey, &root, &node.publisher),
            (PrincipalEventKind::RevokeKey, &root, &node.publisher),
        ];
        if !vouched.is_empty() {
            events.push((PrincipalEventKind::Vouch, &root, &node.publisher));
        }
        let record = principal_record_vouching_for_tests(&root, &events, vouched)
            .verify()
            .unwrap();
        let pin = PrincipalPinEntry {
            principal: record.principal().clone(),
            pin_id: "pin".into(),
            record,
        };
        registry_store(node, SignerStatus::Active)
            .with_succession_chain(&[])
            .with_principal_records(vec![pin])
    }

    /// A bundle tree whose manifest and one tool each state a signature by
    /// the publisher over the given hashes. The signatures are not real: the
    /// loader judges standing, not the signature.
    fn publisher_bundle(node: &Node, name: &str, manifest_hash: &str, item_hash: &str) -> PathBuf {
        let dir = node.bundle_dir(name);
        let fingerprint = publisher_fingerprint(node);
        for (rel, hash) in [
            (".ryeos/manifest.yaml", manifest_hash),
            (".ryeos/tools/item.py", item_hash),
        ] {
            let path = dir.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                path,
                format!("# ryeos:signed:2026-01-01T00:00:00Z:{hash}:c2ln:{fingerprint}\nbody\n"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.join(".ryeos/node/routes")).unwrap();
        std::fs::write(dir.join(".ryeos/node/routes/demo.yaml"), "path: /demo\n").unwrap();
        dir
    }

    fn register_laned(node: &Node, name: &str, bundle: &Path) {
        std::fs::create_dir_all(node.registrations()).unwrap();
        let mut body = crate::bundle_tree::registration_body(bundle).unwrap();
        body["publisher_fingerprint"] = lane_value()["publisher_fingerprint"].clone();
        body["lane"] = lane_value();
        let yaml = serde_yaml::to_string(&body).unwrap();
        std::fs::write(
            node.registrations().join(format!("{name}.yaml")),
            lillux::signature::sign_content(&yaml, node.identity.signing_key(), "#", None),
        )
        .unwrap();
    }

    fn loader_for<'a>(node: &'a Node, store: &'a TrustStore) -> BundleBootstrapLoader<'a> {
        BundleBootstrapLoader {
            app_root: node.root.path(),
            trust_store: store,
        }
    }

    #[test]
    fn a_registry_revoked_native_bundle_is_skipped_and_reported_while_the_rest_loads() {
        let node = Node::new();
        node.register("core");
        let demo = publisher_bundle(&node, "demo", &"a".repeat(64), &"b".repeat(64));
        node.register_signed_by("demo", &demo, node.identity.signing_key());
        let store = registry_store(&node, SignerStatus::Revoked);

        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert_eq!(
            loaded.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["core"]
        );
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].name, "demo");
        assert_eq!(skipped[0].code, BUNDLE_SIGNER_REVOKED);
        assert_eq!(
            skipped[0].signer,
            Some(SkippedSigner {
                fingerprint: publisher_fingerprint(&node),
                standing_code: "signer_revoked",
            })
        );
        assert!(
            skipped[0].message.contains("signer_revoked"),
            "{}",
            skipped[0].message
        );

        // It contributes nothing: neither its tool nor its route lies under
        // any root the node loads, so neither resolves.
        let tool = demo.join(".ryeos/tools/item.py");
        let route = demo.join(".ryeos/node/routes/demo.yaml");
        assert!(tool.is_file() && route.is_file());
        for record in &loaded {
            assert!(!tool.starts_with(&record.path));
            assert!(!route.starts_with(&record.path));
        }
    }

    #[test]
    fn a_record_revoked_laned_bundle_is_skipped_and_reported() {
        let node = Node::new();
        node.register("core");
        let pulled = publisher_bundle(&node, "pulled", &"a".repeat(64), &"b".repeat(64));
        register_laned(&node, "pulled", &pulled);
        let store = record_revoked_store(&node, &[]);

        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "core");
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].name, "pulled");
        assert_eq!(skipped[0].code, BUNDLE_SIGNER_REVOKED);
        assert_eq!(
            skipped[0]
                .signer
                .as_ref()
                .map(|signer| signer.standing_code),
            Some("principal_key_revoked")
        );
        assert!(
            skipped[0].message.contains("principal_key_revoked"),
            "{}",
            skipped[0].message
        );
        // Still registered, so it still holds its name.
        let registered = loader_for(&node, &store).load_registrations().unwrap();
        assert!(
            registered
                .iter()
                .any(|r| r.name == "pulled" && r.lane.is_some())
        );
    }

    #[test]
    fn a_record_revoked_bundle_loads_only_when_the_manifest_and_every_item_are_vouched() {
        let node = Node::new();
        node.register("core");
        let manifest_hash = "a".repeat(64);
        let item_hash = "b".repeat(64);
        let demo = publisher_bundle(&node, "demo", &manifest_hash, &item_hash);
        node.register_signed_by("demo", &demo, node.identity.signing_key());

        // The manifest is vouched and the item is not: left out.
        let store = record_revoked_store(&node, std::slice::from_ref(&manifest_hash));
        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].code, BUNDLE_SIGNER_REVOKED);

        // Every digest vouched: loaded.
        let mut vouched = vec![manifest_hash, item_hash];
        vouched.sort();
        let store = record_revoked_store(&node, &vouched);
        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert!(skipped.is_empty());
        assert_eq!(loaded.len(), 2);
    }

    #[test]
    fn an_unsigned_data_file_is_never_judged_and_the_bundle_loads() {
        let node = Node::new();
        node.register("core");
        let demo = publisher_bundle(&node, "demo", &"a".repeat(64), &"b".repeat(64));
        // A data file with no signature line, and one whose first line only
        // mentions the signing prefix without stating a signature.
        std::fs::create_dir_all(demo.join("data")).unwrap();
        std::fs::write(demo.join("data/table.csv"), "a,b\n1,2\n").unwrap();
        std::fs::write(
            demo.join("data/notes.txt"),
            "see ryeos:signed: for details\n",
        )
        .unwrap();
        node.register_signed_by("demo", &demo, node.identity.signing_key());
        let store = registry_store(&node, SignerStatus::Active);

        ryeos_bundle::signer_standing::audit_tree_signers(&demo, &store).unwrap();
        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(loaded.len(), 2);
        assert!(loaded.iter().any(|r| r.name == "demo"));

        // Under a revoked signer the refusal names a signed file, never one
        // of the unsigned data files.
        let store = registry_store(&node, SignerStatus::Revoked);
        let refusal = ryeos_bundle::signer_standing::audit_tree_signers(&demo, &store).unwrap_err();
        assert!(refusal.path.starts_with(".ryeos/"), "{refusal}");
    }

    #[test]
    fn a_native_bundle_with_a_bad_signature_is_not_skipped_and_stays_fatal() {
        let node = Node::new();
        node.register("core");
        let demo = node.bundle_dir("demo");
        std::fs::create_dir_all(demo.join(".ryeos")).unwrap();
        let signed = lillux::signature::sign_content("name: demo\n", &node.publisher, "#", None);
        std::fs::write(
            demo.join(".ryeos/manifest.yaml"),
            signed.replace("name: demo", "name: tampered"),
        )
        .unwrap();
        node.register_signed_by("demo", &demo, node.identity.signing_key());
        let store = registry_store(&node, SignerStatus::Active);

        // Standing is not what is wrong with it: it is loaded, not skipped...
        let (loaded, skipped) = loader_for(&node, &store)
            .load_bundle_section_reporting_skipped()
            .unwrap();
        assert!(skipped.is_empty());
        assert_eq!(loaded.len(), 2);
        // ...and the manifest check that follows still refuses it.
        let error =
            ryeos_bundle::manifest::load_verified_manifest(&demo.join(".ryeos"), "demo", &store)
                .unwrap_err();
        assert!(
            format!("{error:#}").contains("signature verification failed"),
            "{error:#}"
        );
    }
}
