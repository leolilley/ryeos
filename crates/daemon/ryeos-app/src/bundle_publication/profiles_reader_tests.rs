use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::profiles_reader::{ProfilesReadError, read_release_profile_files};
use super::test_publication::{SetSpec, TestPublisher, TestPublisherPolicy, publish_set};
use super::{
    PublicationBlobReader, PublicationObjectReader, PublicationTransportError, ReleasePolicyBinding,
};
use ryeos_bundle_publication_contract::BundleTarget;
use serde_json::Value;

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: "official".into(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

fn file(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn dirs_755(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
}

fn core_tree(root: &Path) -> PathBuf {
    let dir = root.join("core");
    file(&dir.join(".ryeos/item.txt"), "core");
    dirs_755(&dir);
    dir
}

fn profiles_tree(root: &Path) -> PathBuf {
    let dir = root.join("node-profiles");
    file(&dir.join(".ryeos/item.txt"), "profiles");
    file(&dir.join("profiles/standard.yaml"), "standard: body\n");
    file(&dir.join("profiles/hosted-node.yaml"), "hosted: body\n");
    dirs_755(&dir);
    dir
}

struct Published {
    _dir: tempfile::TempDir,
    cas: lillux::CasStore,
    publisher: TestPublisher,
    publication: String,
}

fn publish(with_member: bool) -> Published {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().join("cas"));
    let publisher = TestPublisher::from_seed(7);
    let core = core_tree(dir.path());
    let profiles = profiles_tree(dir.path());
    let mut bundles = vec![("core", core.as_path())];
    if with_member {
        bundles.push(("node-profiles", profiles.as_path()));
    }
    let published = publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher,
            binding: binding(),
            set_name: "development",
            target: BundleTarget::Portable,
            substrate_protocol: 1,
            substrate_image_digest: &format!("sha256:{}", "9".repeat(64)),
            sequence: 0,
            previous_publication_attestation_hash: None,
            bundles,
        },
    )
    .unwrap();
    Published {
        _dir: dir,
        cas,
        publisher,
        publication: published.coordinate.catalog_publication_attestation_hash,
    }
}

fn read<O: PublicationObjectReader, B: PublicationBlobReader>(
    published: &Published,
    objects: &O,
    blobs: &B,
    policy: &TestPublisherPolicy,
) -> Result<super::profiles_reader::ReleaseProfileFiles, ProfilesReadError> {
    read_release_profile_files(
        &published.publication,
        "official",
        "development",
        "stable",
        None,
        objects,
        blobs,
        policy,
    )
}

#[test]
fn the_profile_files_come_from_the_member_alone() {
    let published = publish(true);
    let policy = TestPublisherPolicy::trusting(&published.publisher);
    let files = read(&published, &published.cas, &published.cas, &policy).unwrap();
    assert_eq!(files.set_name, "development");
    let names: Vec<_> = files.files.keys().map(String::as_str).collect();
    assert_eq!(names, ["hosted-node", "standard"]);
    assert_eq!(files.files["standard"], "standard: body\n");
}

#[test]
fn a_set_without_the_member_is_refused_with_its_code() {
    let published = publish(false);
    let policy = TestPublisherPolicy::trusting(&published.publisher);
    match read(&published, &published.cas, &published.cas, &policy) {
        Err(ProfilesReadError::MemberMissing(crate::handler_error::HandlerError::Structured {
            code,
            ..
        })) => assert_eq!(code, "bundle_release_set_profiles_missing"),
        other => panic!("expected the missing-member refusal: {other:?}"),
    }
}

#[test]
fn another_publishers_release_is_unverified() {
    let published = publish(true);
    let stranger = TestPublisher::from_seed(8);
    let policy = TestPublisherPolicy::trusting(&stranger);
    match read(&published, &published.cas, &published.cas, &policy) {
        Err(ProfilesReadError::Unverified(_)) => {}
        other => panic!("expected an unverified chain: {other:?}"),
    }
}

struct Tampered<'a>(&'a lillux::CasStore);

impl PublicationBlobReader for Tampered<'_> {
    fn get_blob(&self, hash: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.get_blob(hash)?.map(|mut bytes| {
            bytes.push(b'!');
            bytes
        }))
    }
}

#[test]
fn a_profile_whose_bytes_disagree_with_the_manifest_is_unverified() {
    let published = publish(true);
    let policy = TestPublisherPolicy::trusting(&published.publisher);
    match read(
        &published,
        &published.cas,
        &Tampered(&published.cas),
        &policy,
    ) {
        Err(ProfilesReadError::Unverified(error)) => {
            assert!(format!("{error:#}").contains("disagrees"), "{error:#}")
        }
        other => panic!("expected a hash disagreement: {other:?}"),
    }
}

struct Unreachable;

impl PublicationObjectReader for Unreachable {
    fn get_object(&self, _hash: &str) -> anyhow::Result<Option<Value>> {
        Err(anyhow::Error::new(PublicationTransportError(
            "connection refused".into(),
        )))
    }
}

#[test]
fn an_unreachable_remote_is_a_transport_error_and_not_a_missing_member() {
    let published = publish(true);
    let policy = TestPublisherPolicy::trusting(&published.publisher);
    match read(&published, &Unreachable, &published.cas, &policy) {
        Err(ProfilesReadError::Transport(error)) => {
            assert!(
                format!("{error:#}").contains("connection refused"),
                "{error:#}"
            )
        }
        other => panic!("expected a transport error: {other:?}"),
    }
}
