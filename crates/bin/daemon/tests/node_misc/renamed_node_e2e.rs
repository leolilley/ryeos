//! A node whose control directory was renamed from `.ai` to `.ryeos` by hand
//! keeps its key and boots again after `ryeos init`: init lists the first
//! holder's recording, a confirmed run reinstalls each bundle so its
//! registration names the new directory, the node's doctor passes and its
//! daemon starts.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use serde_json::Value;

fn ryeos(app_root: &Path, home: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", app_root)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("RYEOS_CLIENT_KEY")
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

fn init(app_root: &Path, home: &Path, confirm: Option<&str>) -> Output {
    init_from(
        &common::workspace_root().join("bundles"),
        "local",
        app_root,
        home,
        confirm,
    )
}

fn init_from(
    bundles: &Path,
    host_class: &str,
    app_root: &Path,
    home: &Path,
    confirm: Option<&str>,
) -> Output {
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    // The node is started below, so it records the digest of the binaries
    // that start it, as the node's own start computes it.
    let digest = ryeos_node::native_substrate::native_substrate_image_digest(
        common::ryeosd_binary()
            .parent()
            .expect("ryeosd binary has a parent dir"),
    )
    .expect("the native substrate digest");
    let mut args = vec![
        "init",
        "--app-root",
        text(app_root),
        "--source",
        text(bundles),
        "--node-profile",
        "core",
        "--host-class",
        host_class,
        "--trust-file",
        text(&trust),
        "--substrate-image-digest",
        &digest,
        "--substrate-protocol",
        "1",
        "--confirm-plan",
        "--json",
    ];
    if let Some(confirm) = confirm {
        args.extend(["--confirm-first-holder-scope-additions", confirm]);
    }
    ryeos(app_root, home, &args)
}

fn report(output: &Output) -> Value {
    assert!(output.status.success(), "init failed: {}", printed(output));
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("init printed no JSON ({error}): {}", printed(output)))
}

/// The node as it stood before its authority log began, reached as such a node
/// was left: its log gone and its completion the one such a node wrote.
/// Remove the node's authority log and rewrite its init completion without
/// the mark that a log held an entry, signed again by the operator's key and
/// sealed by the node, so the completion stands as the earlier node wrote it.
pub(crate) fn before_the_log(app_root: &Path) {
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(
        app_root,
    ))
    .expect("the node's authority log");
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's identity");
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path(),
    )
    .expect("the operator's key");
    let path = app_root.join(".ryeos/config/onboarding/init-completion.json");
    let mut document: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("the init completion"))
            .expect("the init completion is JSON");
    document["body"]
        .as_object_mut()
        .expect("the completion body")
        .remove("log_started");
    let canonical = lillux::canonical_json(&document["body"]).expect("the canonical body");
    let sign = |key: &lillux::crypto::Ed25519SigningKey| {
        ryeos_node::offline_operation::contract::encode_signature(&key.sign(canonical.as_bytes()))
    };
    document["signature"] = serde_json::json!(sign(&operator));
    document["node_seal"] = serde_json::json!(sign(node.signing_key()));
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&document).expect("the completion bytes"),
    )
    .expect("write the completion");
}

/// The registrations as a node set up before the rename wrote them: each
/// signed by the node's key, its `path` under the old `.ai` directory.
fn plant_old_registrations(app_root: &Path) -> Vec<String> {
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's identity");
    let dir = app_root.join(".ryeos/node/bundles");
    let root = std::fs::canonicalize(app_root).expect("app root");
    let mut planted = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("registrations") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let content = std::fs::read_to_string(&path).expect("registration");
        let body: serde_yaml::Value = serde_yaml::from_str(
            &content
                .lines()
                .filter(|line| !line.starts_with("# ryeos:signed:"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .expect("registration body");
        let mut body = body;
        let old = body["path"].as_str().expect("path").to_owned();
        let moved = old.replacen(
            root.join(".ryeos").to_str().unwrap(),
            root.join(".ai").to_str().unwrap(),
            1,
        );
        assert_ne!(old, moved, "{old}");
        body["path"] = serde_yaml::Value::String(moved);
        std::fs::write(
            &path,
            lillux::signature::sign_content(
                &serde_yaml::to_string(&body).unwrap(),
                node.signing_key(),
                "#",
                None,
            ),
        )
        .expect("write the old registration");
        planted.push(path.file_name().unwrap().to_string_lossy().into_owned());
    }
    assert!(!planted.is_empty(), "the node has registrations");
    planted
}

fn registration_paths(app_root: &Path) -> Vec<String> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(app_root.join(".ryeos/node/bundles")).expect("registrations") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            let text = std::fs::read_to_string(&path).expect("registration");
            paths.extend(
                text.lines()
                    .filter_map(|line| line.strip_prefix("path: "))
                    .map(str::to_owned),
            );
        }
    }
    paths.sort();
    paths
}

fn fingerprint_of_key(app_root: &Path) -> String {
    ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's identity")
    .fingerprint()
    .to_owned()
}

fn registration_bytes(app_root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(app_root.join(".ryeos/node/bundles")).expect("registrations") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            files.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).expect("registration"),
            ));
        }
    }
    files.sort();
    files
}

/// What a person does on a node set up before the authority log existed: the
/// control directory is renamed by hand, and `ryeos init` lists the first
/// holder's recording (and changes nothing), then a confirmed run records it
/// and reinstalls the bundles, so every registration names the new directory.
/// The node's start is shown by the next test: a CLI-set-up node on a runner
/// has no delegated cgroup subtree to start in.
#[test]
fn a_node_renamed_by_hand_is_recorded_and_re_pointed_by_init() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    report(&init(&app_root, &home, None));
    let node_fingerprint = fingerprint_of_key(&app_root);
    // The node as it stood before the log and before the rename: registrations
    // naming the old `.ai` directory.
    plant_old_registrations(&app_root);
    before_the_log(&app_root);
    // The person renames the control directory by hand: it was `.ai`, it is
    // `.ryeos`.
    std::fs::rename(app_root.join(".ryeos"), app_root.join(".ai")).unwrap();
    std::fs::rename(app_root.join(".ai"), app_root.join(".ryeos")).unwrap();
    let planted = registration_paths(&app_root);
    assert!(
        planted.iter().all(|path| path.contains("/.ai/")),
        "{planted:?}"
    );
    let planted_bytes = registration_bytes(&app_root);

    // A bare run lists the recording and changes nothing.
    let shown = report(&init(&app_root, &home, None));
    let list = &shown["first_holder_scope_additions"];
    assert_eq!(list["applied"], false, "{shown}");
    assert_eq!(
        registration_bytes(&app_root),
        planted_bytes,
        "a bare init changed a registration"
    );

    // The confirmed run records the grant and reinstalls the bundles.
    let digest = list["confirmation"].as_str().unwrap().to_owned();
    let confirmed = report(&init(&app_root, &home, Some(&digest)));
    assert_eq!(
        confirmed["first_holder_scope_additions"]["applied"], true,
        "{confirmed}"
    );
    let moved = registration_paths(&app_root);
    assert_eq!(moved.len(), planted.len());
    assert!(
        moved.iter().all(|path| path.contains("/.ryeos/")),
        "{moved:?}"
    );
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);

    // What the node's start verifies first (`verify_initialized` runs this):
    // the init completion's chain and the registrations it pins. A CLI-set-up
    // node cannot start on a runner (no delegated cgroup subtree to start in),
    // so the start's own check is run here.
    ryeos_node::init::verify_init_completion(&app_root)
        .expect("the node would start after the confirmed init");

    // Doctor, with its bundle checks, passes.
    let doctor = ryeos(
        &app_root,
        &home,
        &["node", "doctor", "--app-root", text(&app_root), "--json"],
    );
    assert!(doctor.status.success(), "{}", printed(&doctor));
}

/// The node's start after `ryeos init`: a node whose registrations name the
/// old directory does not boot; after init it does, reads running and stops.
/// Run with the test daemon (a runner has no delegated cgroup subtree for a
/// CLI-started node).
#[tokio::test(flavor = "multi_thread")]
async fn a_renamed_node_boots_after_init_and_not_before() {
    let keys = tempfile::tempdir().expect("key directory");
    let (mut b, _fixture) = common::DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        common::fast_fixture::log_genesis_for_holders(state_path, &[])
    })
    .await
    .expect("start the node");
    b.stop_gracefully().await.expect("stop to plant");
    let app_root = b.state_path.clone();
    plant_old_registrations(&app_root);
    common::fast_fixture::seal_initialized_state(&app_root)
        .expect("the completion pins the registrations as planted");
    let planted = registration_paths(&app_root);
    assert!(
        planted.iter().all(|path| path.contains("/.ai/")),
        "{planted:?}"
    );
    let node_fingerprint = fingerprint_of_key(&app_root);

    // The node does not boot on registrations that name the old directory.
    b.respawn_with(|_| {})
        .await
        .expect_err("the node booted on registrations naming the old directory");

    // `ryeos init` on the stopped node reinstalls its bundles; the node boots.
    // The node runs the profile as the fixture narrows it, so init is given
    // the profile source narrowed the same way and the node's own host class.
    let home = b.user_space.path().to_path_buf();
    let source = tempfile::tempdir().expect("the profile source root");
    common::fast_fixture::author_direct_host_profile_source(
        &common::workspace_root().join("bundles"),
        "core",
        source.path(),
    )
    .expect("the narrowed profile source");
    let substrate: Value = serde_json::from_slice(
        &std::fs::read(app_root.join(".ryeos/node/substrate-identity.json"))
            .expect("the node's substrate identity"),
    )
    .expect("substrate identity JSON");
    let host_class = substrate["host_class"].as_str().expect("a host class");
    let mut done = report(&init_from(
        source.path(),
        host_class,
        &app_root,
        &home,
        None,
    ));
    if let Some(list) = done["first_holder_scope_additions"].as_object() {
        let digest = list["confirmation"].as_str().expect("a digest").to_owned();
        done = report(&init_from(
            source.path(),
            host_class,
            &app_root,
            &home,
            Some(&digest),
        ));
    }
    let moved = registration_paths(&app_root);
    assert!(
        moved.iter().all(|path| path.contains("/.ryeos/")),
        "{moved:?}"
    );
    b.respawn_with(|_| {})
        .await
        .unwrap_or_else(|error| panic!("the node boots after init ({done}): {error:#}"));
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    drop(keys);
    b.stop_gracefully().await.expect("stop");
}
