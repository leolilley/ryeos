use std::path::{Path, PathBuf};

use super::*;
use crate::kind_registry::KindRegistry;
use crate::trust::{SignerRecord, SignerRole, SignerScope, SignerSpace, SignerStatus, TrustStore};

const ROLE_SCHEMA: &str = r##"location:
  directory: node/roles
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
metadata:
  rules:
    name:
      from: filename
      required: true
composed_value_contract:
  root_type: mapping
  required: {}
effective_trust:
  include_references: false
resolution: []
composer: handler:ryeos/core/identity
"##;

/// A stand-in for the authority log head's record of node-space role files.
#[derive(Debug, Default)]
struct MapRecord(std::sync::Mutex<std::collections::HashMap<PathBuf, String>>);

impl NodeRoleRecord for MapRecord {
    fn recorded(&self, path: &Path) -> Result<Option<String>, NodeRoleRecordError> {
        Ok(self.0.lock().unwrap().get(path).cloned())
    }

    fn records_role(&self, name: &str) -> Result<bool, NodeRoleRecordError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .keys()
            .any(|path| path.file_stem().is_some_and(|stem| stem == name)))
    }
}

struct Node {
    engine: Engine,
    record: std::sync::Arc<MapRecord>,
    node_key: lillux::crypto::Ed25519SigningKey,
    publisher: lillux::crypto::Ed25519SigningKey,
    app: tempfile::TempDir,
    bundle: PathBuf,
    _kind_dir: tempfile::TempDir,
}

fn node() -> Node {
    let kind_key = lillux::crypto::Ed25519SigningKey::from_seed(&[141u8; 32]);
    let kind_trust = TrustStore::from_signers(vec![crate::trust::TrustedSigner {
        fingerprint: lillux::signature::compute_fingerprint(&kind_key.public_key()),
        verifying_key: kind_key.public_key(),
        label: None,
    }]);
    let kind_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(kind_dir.path().join("role")).unwrap();
    std::fs::write(
        kind_dir.path().join("role/role.kind-schema.yaml"),
        lillux::signature::sign_content(ROLE_SCHEMA, &kind_key, "#", None),
    )
    .unwrap();
    let kinds = KindRegistry::load_base(&[kind_dir.path().to_path_buf()], &kind_trust).unwrap();

    let app = tempfile::tempdir().unwrap();
    let bundle = app.path().join(".ryeos/bundles/sample");
    let node_key = lillux::crypto::Ed25519SigningKey::from_seed(&[142u8; 32]);
    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[143u8; 32]);
    let mut record = SignerRecord::new(
        &publisher.public_key(),
        "publisher",
        SignerRole::Publisher,
        SignerScope {
            spaces: vec![SignerSpace::Bundle],
            kinds: vec!["*".to_string()],
            projects: Vec::new(),
        },
        SignerStatus::Active,
    );
    record.event = "e".repeat(64);
    let mut engine = Engine::new(
        kinds,
        crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors(),
        vec![bundle.clone()],
    )
    .with_node_config_root(app.path().to_path_buf());
    let logged = std::sync::Arc::new(MapRecord::default());
    engine = engine.with_node_role_record(logged.clone());
    engine.trust_store = TrustStore::from_registry(node_key.public_key(), vec![record]).unwrap();
    Node {
        engine,
        record: logged,
        node_key,
        publisher,
        app,
        bundle,
        _kind_dir: kind_dir,
    }
}

impl Node {
    fn node_fp(&self) -> String {
        lillux::signature::compute_fingerprint(&self.node_key.public_key())
    }

    fn read(&self, name: &str) -> Result<RoleSource, RoleSourceRefusal> {
        self.engine.read_role(name, &self.node_fp())
    }

    /// Record the node-space role file `name` as it is now, as an act would.
    fn log(&self, name: &str) {
        let path = self
            .app
            .path()
            .join(".ryeos/node/roles")
            .join(format!("{name}.yaml"));
        let digest = lillux::cas::sha256_hex(&std::fs::read(&path).unwrap());
        self.record.0.lock().unwrap().insert(path, digest);
    }
}

fn plant(root: &Path, name: &str, body: &str, signer: Option<&lillux::crypto::Ed25519SigningKey>) {
    let directory = root.join(".ryeos/node/roles");
    std::fs::create_dir_all(&directory).unwrap();
    let text = match signer {
        Some(key) => lillux::signature::sign_content(body, key, "#", None),
        None => body.to_owned(),
    };
    std::fs::write(directory.join(format!("{name}.yaml")), text).unwrap();
}

const BODY: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
const WIDER: &str = "capabilities:\n  - name: ryeos.execute.service.trust/list\n    scope: any\n  - name: ryeos.execute.service.vault/list\n    scope: any\nexpiry_required: true\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";

fn capability_count(source: &RoleSource) -> usize {
    source.body["capabilities"].as_sequence().unwrap().len()
}

#[test]
fn a_signed_role_is_found_by_name_and_a_re_signed_one_is_read_anew() {
    crate::skip_without_live_bundles!();
    let node = node();
    plant(&node.bundle, "reader", BODY, Some(&node.publisher));
    let first = node.read("reader").unwrap();
    assert_eq!(first.space, ItemSpace::Bundle);
    assert_eq!(capability_count(&first), 1);
    plant(&node.bundle, "reader", WIDER, Some(&node.publisher));
    assert_eq!(capability_count(&node.read("reader").unwrap()), 2);
}

#[test]
fn a_node_role_counts_under_the_node_key_only() {
    crate::skip_without_live_bundles!();
    let node = node();
    plant(node.app.path(), "local", BODY, Some(&node.node_key));
    node.log("local");
    assert_eq!(node.read("local").unwrap().space, ItemSpace::Node);
    plant(node.app.path(), "local", BODY, Some(&node.publisher));
    node.log("local");
    let refused = node.read("local").unwrap_err();
    assert_eq!(refused.code(), "role_untrusted", "{refused}");
}

#[test]
fn an_unsigned_or_untrusted_role_is_not_loaded_and_names_its_file() {
    crate::skip_without_live_bundles!();
    let node = node();
    plant(&node.bundle, "unsigned", BODY, None);
    let stranger = lillux::crypto::Ed25519SigningKey::from_seed(&[144u8; 32]);
    plant(&node.bundle, "stranger", BODY, Some(&stranger));
    for name in ["unsigned", "stranger"] {
        match node.read(name).unwrap_err() {
            RoleSourceRefusal::Untrusted { file, .. } => {
                assert!(file.ends_with(&format!("{name}.yaml")), "{file}")
            }
            other => panic!("{name}: expected role_untrusted, got {other:?}"),
        }
    }
}

#[test]
fn a_role_in_two_spaces_is_ambiguous_naming_both() {
    crate::skip_without_live_bundles!();
    let node = node();
    plant(&node.bundle, "twice", BODY, Some(&node.publisher));
    plant(node.app.path(), "twice", BODY, Some(&node.node_key));
    node.log("twice");
    let refused = node.read("twice").unwrap_err();
    assert_eq!(refused.code(), "role_ambiguous");
    let RoleSourceRefusal::Ambiguous { first, second, .. } = refused else {
        unreachable!()
    };
    assert!(first.ends_with("twice.yaml") && second.ends_with("twice.yaml"));
    assert_ne!(first, second);
}

#[test]
fn a_missing_role_is_unknown_by_name() {
    crate::skip_without_live_bundles!();
    let node = node();
    let refused = node.read("absent").unwrap_err();
    assert_eq!(refused.code(), "role_unknown");
    assert_eq!(refused.role(), "absent");
}

/// A node-signed role file counts only as the log records it: an older
/// node-signed copy put back and a file the log never recorded are refused.
#[test]
fn a_node_role_counts_only_as_the_log_records_it() {
    crate::skip_without_live_bundles!();
    let node = node();
    plant(node.app.path(), "local", WIDER, Some(&node.node_key));
    node.log("local");
    let older = std::fs::read(node.app.path().join(".ryeos/node/roles/local.yaml")).unwrap();
    plant(node.app.path(), "local", BODY, Some(&node.node_key));
    node.log("local");
    assert_eq!(capability_count(&node.read("local").unwrap()), 1);
    // The older, wider copy the node also signed is put back.
    std::fs::write(node.app.path().join(".ryeos/node/roles/local.yaml"), older).unwrap();
    let refused = node.read("local").unwrap_err();
    assert_eq!(refused.code(), "node_space_role_not_logged", "{refused}");
    // Signed by the node, never recorded.
    plant(node.app.path(), "unlogged", BODY, Some(&node.node_key));
    assert_eq!(
        node.read("unlogged").unwrap_err().code(),
        "node_space_role_not_logged"
    );
    // A logged file deleted.
    std::fs::remove_file(node.app.path().join(".ryeos/node/roles/local.yaml")).unwrap();
    assert_eq!(
        node.read("local").unwrap_err().code(),
        "node_space_role_not_logged"
    );
}
