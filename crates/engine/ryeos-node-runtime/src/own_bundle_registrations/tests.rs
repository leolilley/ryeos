use super::*;
use crate::identity::NodeIdentity;
use serde_json::json;

const GRANT_DIGEST: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

fn owner(byte: char) -> String {
    format!("pid:v1:{}", byte.to_string().repeat(64))
}

struct Node {
    root: tempfile::TempDir,
    identity: NodeIdentity,
    trust: TrustStore,
}

fn node() -> Node {
    let root = tempfile::tempdir().unwrap();
    let key = root.path().join(".ryeos/node/identity/private_key.pem");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    lillux::crypto::create_signing_key(&key).unwrap();
    let identity = NodeIdentity::load(&key).unwrap();
    let trust = TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
        fingerprint: identity.fingerprint().to_owned(),
        verifying_key: identity.verifying_key().clone(),
        label: Some("test node".to_owned()),
    }]);
    Node {
        root,
        identity,
        trust,
    }
}

impl Node {
    fn own_dir(&self, owner: &str) -> PathBuf {
        self.root
            .path()
            .join(".ryeos/node")
            .join(OWN_BUNDLES_DIR)
            .join(principal_directory_name(owner).unwrap())
    }

    fn registration_dir(&self, owner: &str) -> PathBuf {
        self.root
            .path()
            .join(".ryeos/node")
            .join(OWN_BUNDLE_REGISTRATIONS_DIR)
            .join(principal_directory_name(owner).unwrap())
    }

    /// An own bundle's files and a node-signed record for it.
    fn register(&self, owner_id: &str, name: &str, body: serde_json::Value) {
        std::fs::create_dir_all(self.own_dir(owner_id).join(name)).unwrap();
        let signed = crate::node_document::render_signed_item(
            OWN_BUNDLE_REGISTRATIONS_DIR,
            name,
            &body,
            &self.identity,
        )
        .unwrap();
        let dir = self.registration_dir(owner_id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.yaml")), signed).unwrap();
    }

    fn record(&self, owner_id: &str, name: &str) -> serde_json::Value {
        json!({
            "owner": owner_id,
            "path": self.own_dir(owner_id).join(name),
            "installed_under_grant_digest": GRANT_DIGEST,
        })
    }

    fn read(&self, owner_id: &str) -> Result<Vec<OwnBundleRegistration>> {
        read_own_bundle_registrations(
            self.root.path(),
            owner_id,
            &self.trust,
            self.identity.fingerprint(),
        )
    }
}

fn unreadable(error: anyhow::Error) -> String {
    let text = format!("{error:#}");
    assert!(
        text.starts_with(OWN_BUNDLE_REGISTRATIONS_UNREADABLE),
        "{text}"
    );
    text
}

#[test]
fn a_person_with_no_registration_directory_has_none() {
    let node = node();
    assert!(node.read(&owner('a')).unwrap().is_empty());
}

#[test]
fn a_node_signed_record_reads_back_in_name_order() {
    let node = node();
    let a = owner('a');
    for name in ["zeta", "alpha"] {
        node.register(&a, name, node.record(&a, name));
    }
    let found = node.read(&a).unwrap();
    assert_eq!(
        found.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["alpha", "zeta"]
    );
    assert_eq!(found[0].installed_under_grant_digest, GRANT_DIGEST);
    assert_eq!(
        found[0].path,
        node.own_dir(&a).canonicalize().unwrap().join("alpha")
    );
}

#[test]
fn another_persons_records_are_never_read() {
    let node = node();
    let (a, b) = (owner('a'), owner('b'));
    node.register(&a, "mine", node.record(&a, "mine"));
    node.register(&b, "theirs", node.record(&b, "theirs"));
    let found = node.read(&a).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "mine");
}

#[test]
fn a_record_that_names_another_person_refuses_the_read() {
    let node = node();
    let (a, b) = (owner('a'), owner('b'));
    let mut body = node.record(&a, "stolen");
    body["owner"] = json!(b);
    node.register(&a, "stolen", body);
    assert!(unreadable(node.read(&a).unwrap_err()).contains("names another person"));
}

#[test]
fn a_record_that_points_outside_the_persons_directory_refuses_the_read() {
    let node = node();
    let (a, b) = (owner('a'), owner('b'));
    std::fs::create_dir_all(node.own_dir(&b).join("theirs")).unwrap();
    let mut body = node.record(&a, "escape");
    body["path"] = json!(node.own_dir(&b).join("theirs"));
    node.register(&a, "escape", body);
    assert!(unreadable(node.read(&a).unwrap_err()).contains("outside this person"));
}

#[test]
fn a_record_that_is_not_node_signed_refuses_the_read() {
    let node = node();
    let a = owner('a');
    node.register(&a, "plain", node.record(&a, "plain"));
    let file = node.registration_dir(&a).join("plain.yaml");
    let text = std::fs::read_to_string(&file).unwrap();
    let body: String = text.lines().skip(1).collect::<Vec<_>>().join("\n");
    std::fs::write(&file, body).unwrap();
    unreadable(node.read(&a).unwrap_err());
}

#[test]
fn a_record_with_an_unknown_field_or_a_bad_digest_refuses_the_read() {
    let node = node();
    let a = owner('a');
    let mut extra = node.record(&a, "extra");
    extra["grants"] = json!(["*"]);
    node.register(&a, "extra", extra);
    unreadable(node.read(&a).unwrap_err());
    std::fs::remove_dir_all(node.registration_dir(&a)).unwrap();
    let mut short = node.record(&a, "short");
    short["installed_under_grant_digest"] = json!("abc");
    node.register(&a, "short", short);
    assert!(unreadable(node.read(&a).unwrap_err()).contains("grant digest"));
}

#[test]
fn an_owner_that_is_not_a_principal_id_refuses_the_read() {
    let node = node();
    unreadable(node.read("fp:abc").unwrap_err());
}
