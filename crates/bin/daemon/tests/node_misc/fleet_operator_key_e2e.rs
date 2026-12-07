//! An operator key supplied at init (`ryeos init --operator-key`): the node
//! keeps a sealed copy, the caller's plain PEM is read once and left alone.
//!
//! Each case drives the built `ryeos` binary through a real non-interactive
//! `ryeos init` of the core profile, sealed under a platform unlock file. The
//! key is an owner-only plain PEM outside both app roots. After init the
//! operator is the supplied key on both nodes, the node keys differ, each node
//! holds an issuance bound to its own fingerprint and a sealed key file whose
//! fingerprint is the PEM's, and a byte scan of each app root finds no plain
//! PEM and none of the key's private material. The caller's file is
//! byte-identical afterwards. A second init over a completed node changes
//! nothing; a node whose issuance was deleted is refused with the
//! retained-recovery code; an operator command with no key selected signs with
//! the sealed copy.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::process::Output;

use base64::Engine as _;
use serde_json::Value;

fn ryeos(app_root: &Path, home: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", home)
        .env("HOSTNAME", "testhost")
        .env("NO_COLOR", "1")
        .env_remove("RYEOS_CLIENT_KEY")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

/// `ryeos` acting with the operator key file `key` selected. The command
/// inherits this process's test unlock, so it opens the fixtures' key files.
fn ryeos_as(app_root: &Path, home: &Path, key: &Path, args: &[&str]) -> Output {
    common::unlocked_std_command(common::ryeos_binary())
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

/// The DER of an Ed25519 PKCS#8 private key: the fixed prefix, then the seed.
fn pkcs8_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(seed);
    der
}

/// Write the plain PEM a caller holds for `seed` at `path`, mode 0600, and
/// return the key.
fn write_plain_pem(path: &Path, seed: [u8; 32]) -> lillux::crypto::SigningKey {
    let body = base64::engine::general_purpose::STANDARD.encode(pkcs8_der(&seed));
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
    lillux::atomic_write_private(path, pem.as_bytes()).expect("write the plain operator key");
    lillux::crypto::SigningKey::from_bytes(&seed)
}

/// A platform unlock file: a random secret in a 0600 file outside any app root.
fn unlock_file(dir: &Path) -> PathBuf {
    let path = dir.join("platform-unlock");
    let secret: String = lillux::crypto::generate_random_bytes::<24>()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    lillux::atomic_write_private(&path, secret.as_bytes()).expect("write the unlock file");
    path
}

fn init(app_root: &Path, home: &Path, key: &Path, unlock: &Path) -> Output {
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    ryeos(
        app_root,
        home,
        &[
            "init",
            "--non-interactive",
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
            &format!("sha256:{}", "a".repeat(64)),
            "--substrate-protocol",
            "1",
            "--platform-unlock-file",
            text(unlock),
            "--operator-key",
            text(key),
            "--json",
        ],
    )
}

fn init_report(app_root: &Path, home: &Path, key: &Path, unlock: &Path) -> Value {
    let output = init(app_root, home, key, unlock);
    assert!(output.status.success(), "init failed: {}", printed(&output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(&output)))
}

/// Every byte sequence of the key's private material a file could hold, and
/// the PEM armour a plain copy would carry.
fn private_material(seed: &[u8; 32]) -> Vec<Vec<u8>> {
    let der = pkcs8_der(seed);
    vec![
        b"-----BEGIN".to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(&der)
            .into_bytes(),
        seed.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(seed)
            .into_bytes(),
        seed.iter()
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

fn assert_no_plain_key_under(app_root: &Path, seed: &[u8; 32]) {
    let needles = private_material(seed);
    let mut files = Vec::new();
    files_under(app_root, &mut files);
    for file in files {
        let bytes = std::fs::read(&file).expect("read file");
        for needle in &needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_slice()),
                "{} holds the supplied operator key's plain private material",
                file.display()
            );
        }
    }
}

/// The fingerprint and slot kinds a key file's header names; nothing is
/// unsealed.
fn header_of(path: &Path) -> (String, Vec<String>) {
    let header = lillux::crypto::key_file::read_header(&std::fs::read(path).expect("key file"))
        .expect("a key file header");
    (
        header.fingerprint_hex().expect("fingerprint"),
        header.slot_kinds,
    )
}

#[test]
fn one_supplied_operator_key_is_sealed_into_each_of_two_nodes_with_its_own_issuance() {
    let held = tempfile::tempdir().expect("the operator's own key directory");
    let key_path = held.path().join("roadmap-operator.pem");
    let seed = [91u8; 32];
    let key = write_plain_pem(&key_path, seed);
    let operator = ryeos_engine::trust::compute_fingerprint(&key.verifying_key());
    let before = std::fs::read(&key_path).unwrap();
    let unlock = unlock_file(held.path());

    let mut node_fingerprints = Vec::new();
    let mut roots = Vec::new();
    for _ in 0..2 {
        let app_root = tempfile::tempdir().expect("app root");
        let home = tempfile::tempdir().expect("home");
        let report = init_report(app_root.path(), home.path(), &key_path, &unlock);
        assert_eq!(report["operator_key"], "supplied", "{report}");
        assert_eq!(
            report["user_key_fingerprint"],
            operator.as_str(),
            "{report}"
        );
        assert!(
            report["next_steps"]
                .to_string()
                .contains("plain file outside this node"),
            "the init output says the plain PEM still exists: {report}"
        );
        node_fingerprints.push(report["node_key_fingerprint"].as_str().unwrap().to_owned());

        let ai = app_root.path().join(ryeos_engine::AI_DIR);
        let sealed = ai.join("node/operator/signing/private_key.pem");
        let (fingerprint, slots) = header_of(&sealed);
        assert_eq!(fingerprint, operator, "the sealed copy is the supplied key");
        assert_eq!(slots, ["supplied_secret"]);
        let issuance: Value = serde_json::from_slice(
            &std::fs::read(ai.join("config/onboarding/native-capacity-issuance.json"))
                .expect("each node mints its own capacity issuance"),
        )
        .unwrap();
        assert_eq!(issuance["body"]["operator_fingerprint"], operator.as_str());
        assert_no_plain_key_under(app_root.path(), &seed);
        roots.push((app_root, home));
    }
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        before,
        "the caller's file is left byte-identical"
    );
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
    init_report(first.path(), home.path(), &key_path, &unlock);
    assert_eq!(std::fs::read(&issuance_path).unwrap(), issued);

    // An operator command with no key selected signs with the sealed copy.
    let rotated = ryeos(
        first.path(),
        home.path(),
        &[
            "node",
            "authoring",
            "rotate",
            "--app-root",
            text(first.path()),
        ],
    );
    assert!(
        rotated.status.success(),
        "an offline operation signed with the sealed copy applies: {}",
        printed(&rotated)
    );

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
            .is_some_and(|location| location.contains("on the node's volume")),
        "{row}"
    );

    // An existing node whose issuance is lost never mints a fresh account.
    std::fs::remove_file(&issuance_path).unwrap();
    let refused = init(first.path(), home.path(), &key_path, &unlock);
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
    let held = tempfile::tempdir().expect("held key directory");
    let unlock = unlock_file(held.path());
    let inside = app_root.path().join("operator.pem");
    write_plain_pem(&inside, [92u8; 32]);
    let refused = init(app_root.path(), home.path(), &inside, &unlock);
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
    let supplied = held.path().join("operator.pem");
    write_plain_pem(&supplied, [93u8; 32]);
    let refused = init(app_root.path(), home.path(), &supplied, &unlock);
    assert!(
        !refused.status.success()
            && printed(&refused).contains("operator_key_conflicts_volume_key"),
        "{}",
        printed(&refused)
    );
}

/// A different supplied key over a completed node is refused, and the node
/// keeps its operator.
#[test]
fn a_different_supplied_key_over_a_completed_node_is_refused() {
    let held = tempfile::tempdir().expect("held key directory");
    let unlock = unlock_file(held.path());
    let first = held.path().join("first.pem");
    write_plain_pem(&first, [94u8; 32]);
    let second = held.path().join("second.pem");
    write_plain_pem(&second, [95u8; 32]);
    let app_root = tempfile::tempdir().expect("app root");
    let home = tempfile::tempdir().expect("home");
    let report = init_report(app_root.path(), home.path(), &first, &unlock);
    let refused = init(app_root.path(), home.path(), &second, &unlock);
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
        let sealed = std::fs::read(&volume).expect("the fixture's operator key");
        lillux::atomic_fs::atomic_write_with_mode(&key_path, &sealed, 0o600).unwrap();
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
