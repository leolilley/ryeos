use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use lillux::crypto::{Ed25519SigningKey, generate_signing_key};

use super::{RegistrationRepoint, apply, plan};

struct Node {
    _dir: tempfile::TempDir,
    root: PathBuf,
    key: Ed25519SigningKey,
}

impl Node {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join(".ryeos/node/bundles")).unwrap();
        Self {
            _dir: dir,
            root,
            key: generate_signing_key(),
        }
    }

    fn fingerprint(&self) -> String {
        lillux::signature::compute_fingerprint(&self.key.public_key())
    }

    /// An installed bundle directory under `.ryeos`, and its registration
    /// naming `named` signed by `signer`.
    fn register(&self, name: &str, named: &Path, signer: &Ed25519SigningKey) -> Vec<u8> {
        let body = format!("kind: node\npath: {}\n", named.display());
        let signed = lillux::signature::sign_content(&body, signer, "#", None);
        let file = self.root.join(format!(".ryeos/node/bundles/{name}.yaml"));
        std::fs::write(&file, signed.as_bytes()).unwrap();
        signed.into_bytes()
    }

    fn install(&self, name: &str) {
        std::fs::create_dir_all(self.root.join(format!(".ryeos/bundles/{name}"))).unwrap();
    }

    fn old(&self, name: &str) -> PathBuf {
        self.root
            .join(ryeos_engine::control_directory::SUPERSEDED_CONTROL_DIR)
            .join(format!("bundles/{name}"))
    }

    fn plan(
        &self,
        in_plan: &[&str],
        pinned: Option<&BTreeMap<String, String>>,
    ) -> anyhow::Result<Vec<RegistrationRepoint>> {
        let in_plan: Vec<String> = in_plan.iter().map(|name| (*name).to_owned()).collect();
        plan(
            &self.root,
            &self.key.public_key(),
            &self.fingerprint(),
            &in_plan,
            pinned,
        )
    }

    fn registrations(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(self.root.join(".ryeos/node/bundles"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&path).unwrap(),
                )
            })
            .collect()
    }
}

fn digests(files: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(file, bytes)| {
            (
                file.trim_end_matches(".yaml").to_owned(),
                lillux::sha256_hex(bytes),
            )
        })
        .collect()
}

#[test]
fn a_registration_naming_the_old_directory_is_re_pointed_and_signed_by_the_node() {
    let node = Node::new();
    node.install("later");
    node.register("later", &node.old("later"), &node.key);
    let pinned = digests(&node.registrations());

    let found = node.plan(&[], Some(&pinned)).unwrap();
    assert_eq!(
        found,
        vec![RegistrationRepoint {
            name: "later".into(),
            from: node.old("later"),
            to: node.root.join(".ryeos/bundles/later"),
        }]
    );
    apply(&node.root, &node.key, &found).unwrap();

    let text = String::from_utf8(node.registrations()["later.yaml"].clone()).unwrap();
    assert!(
        text.contains(&format!(
            "path: {}",
            node.root.join(".ryeos/bundles/later").display()
        )),
        "{text}"
    );
    assert!(text.contains("kind: node"), "{text}");
    // Signed again by the node's key, over its own body.
    let first = text.lines().next().unwrap();
    let header = lillux::signature::parse_signature_line(first, "#", None).unwrap();
    let body = text.strip_prefix(first).unwrap().trim_start_matches('\n');
    assert!(lillux::signature::is_valid_signature_for(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        body,
        &node.key.public_key(),
        &node.fingerprint(),
    ));
    // Nothing is left to move: a second plan finds none.
    assert!(node.plan(&[], None).unwrap().is_empty());
}

#[test]
fn a_bundle_of_the_plan_and_a_registration_already_under_ryeos_are_left_alone() {
    let node = Node::new();
    node.install("planned");
    node.install("current");
    node.register("planned", &node.old("planned"), &node.key);
    node.register(
        "current",
        &node.root.join(".ryeos/bundles/current"),
        &node.key,
    );
    assert!(node.plan(&["planned"], None).unwrap().is_empty());
}

#[test]
fn a_registration_signed_by_another_key_refuses_every_re_point_and_writes_nothing() {
    let node = Node::new();
    node.install("good");
    node.install("stranger");
    node.register("good", &node.old("good"), &node.key);
    node.register("stranger", &node.old("stranger"), &generate_signing_key());
    let before = node.registrations();

    let refused = format!("{:#}", node.plan(&[], None).unwrap_err());
    assert!(refused.contains("'stranger'"), "{refused}");
    assert!(
        refused.contains("not signed by this node's key"),
        "{refused}"
    );
    assert_eq!(node.registrations(), before);
}

#[test]
fn a_target_missing_under_ryeos_refuses_and_names_the_registration() {
    let node = Node::new();
    node.register("gone", &node.old("gone"), &node.key);
    let refused = format!("{:#}", node.plan(&[], None).unwrap_err());
    assert!(refused.contains("'gone'"), "{refused}");
    assert!(refused.contains("is not a directory"), "{refused}");
}

#[test]
fn a_registration_changed_since_the_completion_pinned_it_refuses() {
    let node = Node::new();
    node.install("later");
    node.register("later", &node.old("later"), &node.key);
    let mut pinned = digests(&node.registrations());
    pinned.insert("later".into(), "0".repeat(64));
    let refused = format!("{:#}", node.plan(&[], Some(&pinned)).unwrap_err());
    assert!(refused.contains("'later'"), "{refused}");
    assert!(refused.contains("pinned"), "{refused}");

    // A node with no completion has nothing to compare with.
    assert_eq!(node.plan(&[], None).unwrap().len(), 1);
}

#[test]
fn a_registration_that_is_not_utf_8_refuses_by_name() {
    let node = Node::new();
    node.install("later");
    node.register("later", &node.old("later"), &node.key);
    std::fs::write(
        node.root.join(".ryeos/node/bundles/binary.yaml"),
        [0xff, 0xfe, 0x00, 0x80],
    )
    .unwrap();
    let before = node.registrations();
    let refused = format!("{:#}", node.plan(&[], None).unwrap_err());
    assert!(refused.contains("'binary'"), "{refused}");
    assert!(refused.contains("not valid UTF-8"), "{refused}");
    assert_eq!(node.registrations(), before);
}
