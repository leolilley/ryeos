//! A fleet operator key supplied at init: one operator key held off every
//! node initialises two nodes with native capacity, each minting its own
//! capacity issuance, and no node's volume ever holds the key.
//!
//! Each case drives the built `ryeos` binary through a real `ryeos init` of
//! the core profile. The key is an owner-only file outside both app roots.
//! After init the operator is the supplied key on both nodes, the node keys
//! differ, each node holds an issuance bound to its own fingerprint, no
//! operator private key is on either volume, and a byte scan of each app root
//! finds none of the key's private material. A second init over a completed
//! node changes nothing; a node whose issuance was deleted is refused with the
//! retained-recovery code; doctor says the key is held off the node; operator
//! rotation on one node is refused.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::process::Output;

use base64::Engine as _;

use serde_json::Value;

fn ryeos(app_root: &Path, home: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("RYEOS_CLIENT_KEY")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

/// `ryeos` acting with the operator key `key` selected, the way a fleet
/// operator runs every command on a node that holds no operator key.
fn ryeos_as(app_root: &Path, home: &Path, key: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", home)
        .env("HOSTNAME", "testhost")
        .env("NO_COLOR", "1")
        .env("RYEOS_CLIENT_KEY", key)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

fn printed(output: &Output) -> String {
    format!(
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn init(app_root: &Path, home: &Path, key: &Path) -> Output {
    init_stating(app_root, home, key, Some("file"))
}

/// `ryeos init` with the supplied key and, when given, the custody stated for it.
fn init_stating(app_root: &Path, home: &Path, key: &Path, custody: Option<&str>) -> Output {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let mut args = vec![
        "init",
        "--confirm-plan",
        "--app-root",
        text(app_root),
        "--source",
        text(&bundles),
        "--node-profile",
        "core",
        "--host-class",
        "local",
        "--trust-file",
        text(&trust),
        "--substrate-image-digest",
        &digest,
        "--substrate-protocol",
        "1",
        "--operator-key",
        text(key),
        "--json",
    ];
    if let Some(custody) = custody {
        args.extend(["--operator-custody", custody]);
    }
    ryeos(app_root, home, &args)
}

fn init_report(app_root: &Path, home: &Path, key: &Path) -> Value {
    let output = init(app_root, home, key);
    assert!(output.status.success(), "init failed: {}", printed(&output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(&output)))
}

/// Every byte sequence of the key's private material a file could hold.
fn private_material(key: &lillux::crypto::Ed25519SigningKey) -> Vec<Vec<u8>> {
    let pem = key.to_pkcs8_pem().expect("encode key");
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = key.to_pkcs8_der().expect("encode key");
    assert_eq!(&der[14..16], &[0x04, 0x20], "PKCS#8 Ed25519 seed header");
    let secret: [u8; 32] = der[16..48].try_into().expect("32-byte seed");
    vec![
        body.into_bytes(),
        secret.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(secret)
            .into_bytes(),
        secret
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes(),
    ]
}

fn files_under(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(root).expect("read dir") {
        let entry = entry.expect("dir entry");
        let kind = entry.file_type().expect("file type");
        if kind.is_dir() {
            files_under(&entry.path(), out);
        } else if kind.is_file() {
            out.push(entry.path());
        }
    }
}

fn assert_no_private_material(app_root: &Path, key: &lillux::crypto::Ed25519SigningKey) {
    let needles = private_material(key);
    let mut files = Vec::new();
    files_under(app_root, &mut files);
    for file in files {
        let bytes = std::fs::read(&file).expect("read file");
        for needle in &needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_slice()),
                "{} holds the supplied operator key's private material",
                file.display()
            );
        }
    }
}

#[test]
fn one_supplied_operator_key_initialises_two_nodes_each_with_its_own_issuance() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = held.path().join("roadmap-operator.pem");
    let key = lillux::crypto::create_signing_key(&key_path).expect("operator key");
    let operator = ryeos_engine::trust::compute_fingerprint(&key.public_key());

    let mut node_fingerprints = Vec::new();
    let mut roots = Vec::new();
    for _ in 0..2 {
        let app_root = tempfile::tempdir().expect("app root");
        let home = tempfile::tempdir().expect("home");
        let report = init_report(app_root.path(), home.path(), &key_path);
        assert_eq!(report["operator_key"], "supplied", "{report}");
        assert_eq!(
            report["user_key_fingerprint"],
            operator.as_str(),
            "{report}"
        );
        node_fingerprints.push(report["node_key_fingerprint"].as_str().unwrap().to_owned());

        let ai = app_root.path().join(ryeos_engine::AI_DIR);
        assert!(
            !ai.join("node/operator/signing/private_key.pem").exists(),
            "a supplied operator key is never written to the node's volume"
        );
        let issuance: Value = serde_json::from_slice(
            &std::fs::read(ai.join("config/onboarding/native-capacity-issuance.json"))
                .expect("each node mints its own capacity issuance"),
        )
        .unwrap();
        assert_eq!(issuance["body"]["operator_fingerprint"], operator.as_str());
        assert_no_private_material(app_root.path(), &key);
        roots.push((app_root, home));
    }
    assert_ne!(
        node_fingerprints[0], node_fingerprints[1],
        "two nodes, two identities"
    );

    let (first, home) = &roots[0];
    let issuance_path = first
        .path()
        .join(ryeos_engine::AI_DIR)
        .join("config/onboarding/native-capacity-issuance.json");
    let issued = std::fs::read(&issuance_path).unwrap();

    // A second init over the completed node preserves its issuance.
    init_report(first.path(), home.path(), &key_path);
    assert_eq!(std::fs::read(&issuance_path).unwrap(), issued);

    // Doctor says where the operator key lives, with the fleet limit.
    let doctor = ryeos(
        first.path(),
        home.path(),
        &["node", "doctor", "--app-root", text(first.path()), "--json"],
    );
    let rows: Value = serde_json::from_slice(&doctor.stdout)
        .unwrap_or_else(|error| panic!("doctor printed no JSON ({error}): {}", printed(&doctor)));
    let row = rows["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "operator_key"))
        .unwrap_or_else(|| panic!("no operator_key row: {rows}"));
    assert!(
        row["detail"]["location"]
            .as_str()
            .is_some_and(|location| location.contains("held off the node")),
        "{row}"
    );
    assert!(row["detail"]["limit"].is_string(), "{row}");

    // Rotating the shared key on one node is refused.
    let rotate = ryeos(
        first.path(),
        home.path(),
        &[
            "node",
            "operator",
            "rotate",
            "--app-root",
            text(first.path()),
        ],
    );
    assert!(
        !rotate.status.success() && printed(&rotate).contains("operator_rotation_off_volume_key"),
        "{}",
        printed(&rotate)
    );

    // An existing node whose issuance is lost never mints a fresh account.
    std::fs::remove_file(&issuance_path).unwrap();
    let refused = init(first.path(), home.path(), &key_path);
    assert!(
        !refused.status.success()
            && printed(&refused).contains("explicit retained recovery required"),
        "{}",
        printed(&refused)
    );
    assert!(!issuance_path.exists());
}

#[test]
fn a_supplied_key_inside_the_app_root_or_beside_another_volume_key_is_refused() {
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let inside = app_root.path().join("operator.pem");
    lillux::crypto::create_signing_key(&inside).expect("key inside the root");
    let refused = init(app_root.path(), home.path(), &inside);
    assert!(
        !refused.status.success() && printed(&refused).contains("operator_key_inside_app_root"),
        "{}",
        printed(&refused)
    );

    let volume = app_root
        .path()
        .join(ryeos_engine::AI_DIR)
        .join("node/operator/signing/private_key.pem");
    std::fs::create_dir_all(volume.parent().unwrap()).unwrap();
    lillux::crypto::create_signing_key(&volume).expect("a different volume key");
    let held = tempfile::tempdir().expect("held key directory");
    let supplied = held.path().join("operator.pem");
    lillux::crypto::create_signing_key(&supplied).expect("supplied key");
    let refused = init(app_root.path(), home.path(), &supplied);
    assert!(
        !refused.status.success()
            && printed(&refused).contains("operator_key_conflicts_volume_key"),
        "{}",
        printed(&refused)
    );
}

/// A supplied key with no stated custody is refused before anything is
/// written, and the stated custody is what the node's genesis records.
#[test]
fn a_supplied_key_needs_its_custody_stated_and_genesis_records_it() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = held.path().join("roadmap-operator.pem");
    lillux::crypto::create_signing_key(&key_path).expect("operator key");
    let home = tempfile::tempdir().expect("home");

    let refused_root = tempfile::tempdir().expect("app root");
    let refused = init_stating(refused_root.path(), home.path(), &key_path, None);
    assert!(
        !refused.status.success() && printed(&refused).contains("genesis_holder_custody_missing"),
        "{}",
        printed(&refused)
    );
    assert!(
        !refused_root
            .path()
            .join(".ryeos/node/genesis.json")
            .exists(),
        "no genesis is written"
    );

    let app_root = tempfile::tempdir().expect("app root");
    init_report(app_root.path(), home.path(), &key_path);
    let genesis: Value = serde_json::from_slice(
        &std::fs::read(app_root.path().join(".ryeos/node/genesis.json")).expect("genesis"),
    )
    .expect("genesis parses");
    let holder = &genesis["body"]["holders"][0];
    assert_eq!(holder["custody"], "file", "{genesis:#}");
    assert_eq!(holder["role"], "full", "{genesis:#}");
}

/// A stopped-node command signed with the supplied key applies, and a selected
/// key that is not an active operator signer of the node is refused.
#[test]
fn a_stopped_node_command_signed_with_the_supplied_key_applies() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = held.path().join("roadmap-operator.pem");
    lillux::crypto::create_signing_key(&key_path).expect("operator key");
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    init_report(app_root.path(), home.path(), &key_path);

    // A key that is not the node's operator signer is refused before anything
    // is signed or written.
    let stranger = held.path().join("stranger.pem");
    lillux::crypto::create_signing_key(&stranger).expect("another key");
    let refused = ryeos_as(
        app_root.path(),
        home.path(),
        &stranger,
        &[
            "node",
            "authoring",
            "rotate",
            "--app-root",
            text(app_root.path()),
        ],
    );
    assert!(
        !refused.status.success()
            && printed(&refused).contains("offline_operation_signer_ungranted"),
        "{}",
        printed(&refused)
    );

    // The supplied key is the operator: the same command applies.
    let rotated = ryeos_as(
        app_root.path(),
        home.path(),
        &key_path,
        &[
            "node",
            "authoring",
            "rotate",
            "--app-root",
            text(app_root.path()),
        ],
    );
    assert!(
        rotated.status.success(),
        "an offline operation signed with the supplied key applies: {}",
        printed(&rotated)
    );
}

/// A different supplied key over a completed node is refused by the operator
/// genesis, and the node keeps its operator.
#[test]
fn a_different_supplied_key_over_a_completed_node_is_refused() {
    let held = tempfile::tempdir().expect("held key directory");
    let first = held.path().join("first.pem");
    lillux::crypto::create_signing_key(&first).expect("first key");
    let second = held.path().join("second.pem");
    lillux::crypto::create_signing_key(&second).expect("second key");
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let report = init_report(app_root.path(), home.path(), &first);
    let refused = init(app_root.path(), home.path(), &second);
    assert!(!refused.status.success(), "{}", printed(&refused));
    let doctor = ryeos(
        app_root.path(),
        home.path(),
        &[
            "node",
            "doctor",
            "--app-root",
            text(app_root.path()),
            "--json",
        ],
    );
    assert!(
        printed(&doctor).contains(report["user_key_fingerprint"].as_str().unwrap()),
        "the node keeps its first operator: {}",
        printed(&doctor)
    );
}

/// A node whose operator key is held off its volume starts, and answers an
/// operator-only service to that key with no principal record. The fast fixture node
/// is a real daemon whose operator genesis is public; moving the operator's
/// private key off the volume is the state a node initialised with a supplied
/// key is in.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_operator_key_is_held_off_its_volume_starts_and_answers_the_key() {
    use common::DaemonHarness;
    for _ in 0..2 {
        let (mut h, _fixture) = DaemonHarness::start_fast_core_only_prepared()
            .await
            .expect("start fast daemon");
        h.stop_gracefully().await.expect("stop daemon");

        let volume =
            ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone()).operator_signing_key_path();
        let held = tempfile::tempdir().expect("the operator's own key directory");
        let key_path = held.path().join("held-operator.pem");
        let pem = std::fs::read(&volume).expect("the fixture's operator key");
        lillux::atomic_fs::atomic_write_with_mode(&key_path, &pem, 0o600).unwrap();
        std::fs::remove_file(&volume).expect("move the key off the volume");
        h.respawn_with(|_| {})
            .await
            .expect("a node with no operator key on its volume starts");

        let answer = ryeos_as(
            &h.state_path,
            h.user_space.path(),
            &key_path,
            &["external-execution", "status", "--json"],
        );
        assert!(
            answer.status.success(),
            "the operator-only service answers the held key: {}",
            printed(&answer)
        );

        let stranger = held.path().join("stranger.pem");
        lillux::crypto::create_signing_key(&stranger).expect("another key");
        let refused = ryeos_as(
            &h.state_path,
            h.user_space.path(),
            &stranger,
            &["external-execution", "status", "--json"],
        );
        assert!(
            !refused.status.success(),
            "a key with no grant is not answered: {}",
            printed(&refused)
        );
    }
}
