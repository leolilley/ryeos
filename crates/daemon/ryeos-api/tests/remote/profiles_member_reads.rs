//! A consumer reads a release's shipped profiles from the profiles member
//! alone: the fixture remote counts every request, and none is a closure
//! request or names another bundle's records.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use ryeos_api::remote::client::RemoteClient;
use ryeos_api::remote::profiles_member::{SectionNeed, read_release_profiles};
use ryeos_app::bundle_publication::profiles_reader::ProfilesReadError;
use ryeos_app::bundle_publication::test_publication::{
    SetSpec, TestPublisher, TestPublisherPolicy, publish_set,
};
use ryeos_app::bundle_publication::{ReleasePolicyBinding, test_publication::PublishedSet};
use ryeos_bundle_publication_contract::BundleTarget;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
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

/// The member as publishing stages it: the shipped profiles copied by
/// content beside the bundle manifest.
fn stage_member(into: &Path) {
    let root = repo_root();
    std::fs::create_dir_all(into.join(".ryeos")).unwrap();
    std::fs::copy(
        root.join("bundles/node-profiles/.ryeos/manifest.yaml"),
        into.join(".ryeos/manifest.yaml"),
    )
    .unwrap();
    std::fs::create_dir_all(into.join("profiles")).unwrap();
    for entry in std::fs::read_dir(root.join("bundles/.ryeos/node/init/profiles")).unwrap() {
        let path = entry.unwrap().path();
        let target = into.join("profiles").join(path.file_name().unwrap());
        std::fs::copy(&path, &target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    dirs_755(into);
}

fn stage_core(into: &Path) {
    std::fs::create_dir_all(into.join(".ryeos")).unwrap();
    let file = into.join(".ryeos/item.txt");
    std::fs::write(&file, "core").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    dirs_755(into);
}

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: "official".into(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

struct Remote {
    cas: Arc<lillux::CasStore>,
    /// Every path the remote was asked for, and every hash `objects/get`
    /// was asked for.
    paths: Mutex<Vec<String>>,
    /// Hashes the remote answers `missing` for, as a remote without them would.
    hidden: Mutex<BTreeSet<String>>,
    asked: Mutex<BTreeSet<String>>,
}

async fn objects_get(State(remote): State<Arc<Remote>>, Json(body): Json<Value>) -> Json<Value> {
    remote.paths.lock().unwrap().push("/objects/get".into());
    let mut entries = Vec::new();
    for hash in body["object_hashes"].as_array().unwrap() {
        let hash = hash.as_str().unwrap();
        remote.asked.lock().unwrap().insert(hash.to_owned());
        if remote.hidden.lock().unwrap().contains(hash) {
            entries.push(json!({"hash": hash, "kind": "missing_object"}));
            continue;
        }
        match remote.cas.get_object(hash).unwrap() {
            Some(value) => entries.push(json!({"hash": hash, "kind": "object", "value": value})),
            None => entries.push(json!({"hash": hash, "kind": "missing_object"})),
        }
    }
    for hash in body["blob_hashes"].as_array().unwrap() {
        let hash = hash.as_str().unwrap();
        remote.asked.lock().unwrap().insert(hash.to_owned());
        match remote.cas.get_blob(hash).unwrap() {
            Some(bytes) => entries.push(json!({
                "hash": hash,
                "kind": "blob",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes)
            })),
            None => entries.push(json!({"hash": hash, "kind": "missing_blob"})),
        }
    }
    Json(json!({ "entries": entries }))
}

async fn anything_else(State(remote): State<Arc<Remote>>, uri: axum::http::Uri) -> Json<Value> {
    remote.paths.lock().unwrap().push(uri.path().to_owned());
    Json(json!({}))
}

struct Fixture {
    _dir: tempfile::TempDir,
    publisher: TestPublisher,
    published: PublishedSet,
    remote: Arc<Remote>,
    url: String,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(lillux::CasStore::new(dir.path().join("cas")));
    let publisher = TestPublisher::from_seed(7);
    let core = dir.path().join("core");
    let profiles = dir.path().join("node-profiles");
    stage_core(&core);
    stage_member(&profiles);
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
            bundles: vec![
                ("core", core.as_path()),
                ("node-profiles", profiles.as_path()),
            ],
        },
    )
    .unwrap();
    let remote = Arc::new(Remote {
        cas,
        paths: Mutex::new(Vec::new()),
        hidden: Mutex::new(BTreeSet::new()),
        asked: Mutex::new(BTreeSet::new()),
    });
    let app = Router::new()
        .route("/objects/get", post(objects_get))
        .fallback(anything_else)
        .with_state(remote.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Fixture {
        _dir: dir,
        publisher,
        published,
        remote,
        url,
    }
}

fn client(url: &str) -> RemoteClient {
    let identity = Arc::new(
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
            lillux::crypto::Ed25519SigningKey::generate(),
        )
        .unwrap(),
    );
    RemoteClient::new(url, "fp:remote", identity)
}

async fn read(
    fixture: &Fixture,
    url: &str,
) -> Result<ryeos_api::remote::profiles_member::ReleaseProfiles, ProfilesReadError> {
    let policy = TestPublisherPolicy::trusting(&fixture.publisher);
    read_release_profiles(
        &client(url),
        "official",
        "development",
        "stable",
        &fixture
            .published
            .coordinate
            .catalog_publication_attestation_hash,
        None,
        &policy,
        &ryeos_engine::test_support::live_trust_store(),
    )
    .await
}

#[tokio::test]
async fn the_profiles_are_read_without_a_closure_request_or_another_bundles_records() {
    let fixture = fixture().await;
    let profiles = read(&fixture, &fixture.url).await.expect("read the member");

    let shipped: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("bundles/.ryeos/node/init/profiles"))
            .unwrap()
            .map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_suffix(".yaml").unwrap().to_owned()
            })
            .collect();
    let got: BTreeSet<String> = profiles.profiles.keys().cloned().collect();
    assert_eq!(got, shipped, "every shipped profile is read");
    let standard = &profiles.profiles["standard"];
    assert!(
        standard
            .sections
            .values()
            .any(|need| *need == SectionNeed::Optional),
        "a profile names optional sections"
    );
    assert!(
        standard
            .sections
            .values()
            .any(|need| *need == SectionNeed::Required),
        "a profile names required sections"
    );

    let paths = fixture.remote.paths.lock().unwrap().clone();
    assert!(!paths.is_empty());
    assert!(
        paths.iter().all(|path| path == "/objects/get"),
        "only single-object reads: {paths:?}"
    );
    let asked = fixture.remote.asked.lock().unwrap().clone();
    let generation = |name: &str| {
        fixture
            .published
            .generation_hashes
            .iter()
            .find(|(bundle, _)| bundle == name)
            .map(|(_, hash)| hash.clone())
            .unwrap()
    };
    assert!(asked.contains(&generation("node-profiles")));
    assert!(
        !asked.contains(&generation("core")),
        "core's generation is never asked for"
    );
    assert_eq!(profiles.generation_hash, generation("node-profiles"));
}

#[tokio::test]
async fn an_unreachable_remote_is_a_transport_error() {
    let fixture = fixture().await;
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    match read(&fixture, &dead).await {
        Err(ProfilesReadError::Transport(error)) => {
            assert!(!format!("{error:#}").is_empty());
        }
        other => panic!("expected a transport error, not a refusal: {other:?}"),
    }
}

#[tokio::test]
async fn a_remote_that_lacks_a_record_refuses_the_release_and_is_not_a_transport_error() {
    let fixture = fixture().await;
    let member = fixture
        .published
        .generation_hashes
        .iter()
        .find(|(name, _)| name == "node-profiles")
        .map(|(_, hash)| hash.clone())
        .unwrap();
    fixture.remote.hidden.lock().unwrap().insert(member);
    match read(&fixture, &fixture.url).await {
        Err(ProfilesReadError::Unverified(error)) => {
            assert!(format!("{error:#}").contains("absent"), "{error:#}")
        }
        other => panic!("expected the release refused as unverified: {other:?}"),
    }
}
