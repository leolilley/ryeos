//! A node set up before the registrations re-issue existed, whose control
//! directory was then renamed from `.ai` to `.ryeos` by hand, keeps its key
//! and boots again: the first holder tops up the grant, the stopped-node
//! command re-issues each registration at the new root signed by the node's
//! own key, and the node's doctor passes and its daemon starts.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use serde_json::Value;

const SCOPE: &str = "ryeos.offline.node.registrations.reissue";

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
    let bundles = common::workspace_root().join("bundles");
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

/// The holder's grant as a node set up before the command existed wrote it:
/// every capability but that command's.
fn drop_scope(app_root: &Path, holder: &str) {
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's identity");
    let keys = app_root.join(".ryeos/node/auth/authorized_keys");
    let grant =
        ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(holder, &keys, &node)
            .unwrap()
            .expect("the first holder's grant");
    let mut content = grant.content.clone();
    content.capabilities.retain(|entry| entry.name != SCOPE);
    assert_ne!(content.capabilities.len(), grant.content.capabilities.len());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &keys,
        holder,
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            grant.public_key.raw_bytes(),
        ),
        &content,
        &grant.created_at,
        &ryeos_node_runtime::identity::GrantTerms {
            expires_at: grant.expires_at,
            authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                holder, None,
            ),
            issued: grant.issued.clone(),
        },
        node.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

/// The node as it stood before its authority log began: the log is gone and
/// the completion is the one such a node wrote, without the mark that a log
/// held an entry, signed again by the operator key and sealed by the node.
fn before_the_log(app_root: &Path) {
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
    let mut document: Value = serde_json::from_slice(&completion_bytes(app_root)).unwrap();
    document["body"]
        .as_object_mut()
        .unwrap()
        .remove("log_started");
    let canonical = lillux::canonical_json(&document["body"]).unwrap();
    let sign = |key: &lillux::crypto::Ed25519SigningKey| {
        ryeos_node::offline_operation::contract::encode_signature(&key.sign(canonical.as_bytes()))
    };
    document["signature"] = serde_json::json!(sign(&operator));
    document["node_seal"] = serde_json::json!(sign(node.signing_key()));
    std::fs::write(
        app_root.join(".ryeos/config/onboarding/init-completion.json"),
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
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

/// What a person does on a node set up before the operation existed: the
/// control directory is renamed by hand, `ryeos init` tops up the first
/// holder's grant (and re-points the registrations, as it reinstalls the
/// bundles), the command then has nothing left to move, and doctor passes.
/// The node's start is shown by the next test: a CLI-set-up node on a runner
/// has no delegated cgroup subtree to start in.
#[test]
fn a_node_renamed_by_hand_tops_up_re_issues_its_registrations_and_starts() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let first = report(&init(&app_root, &home, None));
    let holder = first["user_key_fingerprint"].as_str().unwrap().to_owned();
    let node_fingerprint = fingerprint_of_key(&app_root);
    // The node as it stood before the operation existed: registrations naming
    // the old `.ai` directory and a grant without the command's capability.
    plant_old_registrations(&app_root);
    drop_scope(&app_root, &holder);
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
    // What each step did to the registrations, reported at the end whether or
    // not it was as expected, so one run shows the whole order.
    let mut notes = vec![format!("planted: {planted:?}")];

    // The grant was changed outside the authority log, as a node set up
    // before the log has it, so the command is refused before it reads the
    // grant's scopes: the completion names a grant the log does not hold.
    let refused = reissue(&app_root, &home);
    assert!(!refused.status.success(), "{}", printed(&refused));
    let refusal = printed(&refused);
    assert!(
        refusal.contains("completion_root_grant_unrecorded"),
        "{refusal}"
    );

    // `ryeos init` on the renamed node: a bare run lists the addition and
    // changes nothing; the confirmed run adds it. Neither touches the
    // registrations.
    let shown = report(&init(&app_root, &home, None));
    let list = &shown["first_holder_scope_additions"];
    assert_eq!(list["applied"], false, "{shown}");
    notes.push(format!(
        "after a bare init: {:?}; bytes {}",
        registration_paths(&app_root),
        if registration_bytes(&app_root) == planted_bytes {
            "unchanged"
        } else {
            "CHANGED"
        }
    ));
    let digest = list["confirmation"].as_str().unwrap().to_owned();
    let added = report(&init(&app_root, &home, Some(&digest)));
    assert_eq!(
        added["first_holder_scope_additions"]["applied"], true,
        "{added}"
    );
    notes.push(format!(
        "after the confirmed init: {:?}; bytes {}",
        registration_paths(&app_root),
        if registration_bytes(&app_root) == planted_bytes {
            "unchanged"
        } else {
            "CHANGED"
        }
    ));
    notes.push(format!(
        "the start's completion check after the confirmed init: {}",
        match ryeos_node::init::verify_init_completion(&app_root) {
            Ok(_) => "passes".to_owned(),
            Err(error) => format!("REFUSED: {error:#}"),
        }
    ));
    // An init with a source reinstalls each bundle and republishes its
    // registration, so on a renamed node it points them at the new root; the
    // re-issue then has nothing left to move.
    let init_repointed = registration_paths(&app_root)
        .iter()
        .all(|path| path.contains("/.ryeos/"));

    // The command now runs with the node's own key and moves each path.
    let done = reissue(&app_root, &home);
    assert!(done.status.success(), "{}", printed(&done));
    let reissued: Value = serde_json::from_slice(&done.stdout)
        .unwrap_or_else(|error| panic!("re-issue printed no JSON ({error}): {}", printed(&done)));
    notes.push(format!("the re-issue reported: {reissued}"));
    assert!(
        init_repointed,
        "init left registrations under the old directory:\n{}",
        notes.join("\n")
    );
    assert!(
        reissued["reissued"].as_array().unwrap().is_empty(),
        "the re-issue moved registrations init had already moved:\n{}",
        notes.join("\n")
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
    // so the start's own check is run here, after init and after the re-issue.
    let verified = ryeos_node::init::verify_init_completion(&app_root);
    notes.push(format!(
        "the start's completion check after the re-issue: {}",
        match &verified {
            Ok(_) => "passes".to_owned(),
            Err(error) => format!("REFUSED: {error:#}"),
        }
    ));
    assert!(
        verified.is_ok(),
        "the node would not start after the top-up init and the re-issue:\n{}",
        notes.join("\n")
    );

    // Doctor, with its bundle checks, passes.
    let doctor = ryeos(
        &app_root,
        &home,
        &["node", "doctor", "--app-root", text(&app_root), "--json"],
    );
    assert!(doctor.status.success(), "{}", printed(&doctor));

    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    notes.push(format!("after the re-issue: {moved:?}"));
    println!("{}", notes.join("\n"));
}

/// A node as it stood before the rename: stopped, its registrations naming
/// the old directory, its init completion pinning exactly those bytes (so the
/// completion is sealed again after the plant). Two holders were named at
/// first init, so each grant is in the authority log: the init operator, and a
/// second holder the completion never named as its operator.
struct OldNode {
    b: common::DaemonHarness,
    root_completion: Vec<u8>,
    second_key: std::path::PathBuf,
    /// A holder whose grant was written while the node ran, as the online
    /// authorize-key does: the grant file is there and the log does not hold it.
    online_key: std::path::PathBuf,
    _keys: tempfile::TempDir,
}

async fn node_before_the_rename() -> OldNode {
    let keys = tempfile::tempdir().expect("key directory");
    let second_key = keys.path().join("second-holder.pem");
    let second = lillux::crypto::create_signing_key(&second_key).expect("second holder key");
    let online_key = keys.path().join("online-holder.pem");
    let online = lillux::crypto::create_signing_key(&online_key).expect("online holder key");
    let (mut b, fixture) = common::DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        common::fast_fixture::log_genesis_for_holders(state_path, &[&second])
    })
    .await
    .expect("start the node");
    b.stop_gracefully().await.expect("stop to plant");
    let app_root = b.state_path.clone();
    common::fast_fixture::write_authorized_key_with_scopes(
        &app_root,
        &online,
        &fixture.node,
        &["*", SCOPE],
    )
    .expect("the online holder's grant, written without a log entry");
    plant_old_registrations(&app_root);
    common::fast_fixture::seal_initialized_state(&app_root)
        .expect("the completion pins the registrations as planted");
    let planted = registration_paths(&app_root);
    assert!(
        planted.iter().all(|path| path.contains("/.ai/")),
        "{planted:?}"
    );
    let root_completion = completion_bytes(&app_root);
    assert!(chain_links(&app_root).is_empty(), "a root has no chain");
    OldNode {
        b,
        root_completion,
        second_key,
        online_key,
        _keys: keys,
    }
}

/// A stopped-node command signed with `key`.
fn stopped_node_command(b: &common::DaemonHarness, key: &Path, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .args(["--app-root", text(&b.state_path), "--json"])
        .env("RYEOS_APP_ROOT", &b.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", b.user_space.path())
        .env("RYEOS_CLIENT_KEY", key)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

fn operator_key_path(b: &common::DaemonHarness) -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(b.state_path.clone()).operator_signing_key_path()
}

/// The node's start after the re-issue: a node whose registrations name the
/// old directory does not boot; after the command it does, reads running and
/// stops. Run with the test daemon (a runner has no delegated cgroup subtree
/// for a CLI-started node).
#[tokio::test(flavor = "multi_thread")]
async fn a_renamed_node_boots_after_the_re_issue_and_not_before() {
    let OldNode {
        mut b,
        root_completion,
        second_key,
        _keys,
        ..
    } = node_before_the_rename().await;
    let app_root = b.state_path.clone();
    let node_fingerprint = fingerprint_of_key(&app_root);

    // The node does not boot on registrations that name the old directory.
    b.respawn_with(|_| {})
        .await
        .expect_err("the node booted on registrations naming the old directory");

    // The command, run with the node stopped, moves them; the node boots.
    let before_tree = file_digests(&app_root);
    // by the second holder, a key the node's init completion never named as
    // its operator.
    let done = stopped_node_command(
        &b,
        &second_key,
        &["node", "reissue-registrations", "--confirm"],
    );
    assert!(done.status.success(), "{}", printed(&done));
    let moved = registration_paths(&app_root);
    assert!(
        moved.iter().all(|path| path.contains("/.ryeos/")),
        "{moved:?}"
    );
    // The root completion was not rewritten: the chain holds it and one
    // successor, made under the re-issue request.
    let head: Value = serde_json::from_slice(&completion_bytes(&app_root)).unwrap();
    let operator = ryeos_node::init::verify_init_completion(&app_root)
        .expect("the chain verifies")
        .expect("a completion exists")
        .operator_fingerprint;
    assert_ne!(
        head["request"]["body"]["signer_fingerprint"], operator,
        "the re-issue was not signed by the init operator"
    );
    assert_ne!(completion_bytes(&app_root), root_completion);
    assert_eq!(
        head["request"]["body"]["operation"],
        "node.registrations.reissue"
    );
    assert_eq!(
        head["body"]["previous_completion_digest"],
        format!("sha256:{}", lillux::sha256_hex(&root_completion))
    );
    assert_eq!(chain_links(&app_root).len(), 2);
    // Nothing else moved: no object, projection, history or key file differs
    // from before the command. What changed is the registrations, the
    // completion's own files, the request's ledger record and the lock file.
    let changed = changed_files(&before_tree, &file_digests(&app_root));
    let outside: Vec<&String> = changed
        .iter()
        .filter(|path| {
            !path.starts_with(".ryeos/node/bundles/")
                && !path.starts_with(".ryeos/config/onboarding/")
                // The lock it ran under; the request's own record is checked
                // below as exactly one added file.
                && !path.starts_with(".ryeos/state/offline-operations/ledger/")
                && path.as_str() != ".ryeos/state/operator.lock"
        })
        .collect();
    assert!(
        outside.is_empty(),
        "the re-issue changed files beyond the registrations and the completion: {outside:?}"
    );
    let ledger: Vec<&String> = changed
        .iter()
        .filter(|path| path.starts_with(".ryeos/state/offline-operations/ledger/"))
        .collect();
    assert!(
        ledger.len() == 1 && !before_tree.contains_key(ledger[0].as_str()),
        "the ledger gained exactly one record and no earlier one changed: {ledger:?}"
    );
    assert!(
        changed
            .iter()
            .any(|path| path.starts_with(".ryeos/node/bundles/")),
        "the registrations changed: {changed:?}"
    );
    // The command again, signed afresh, has nothing left to move and writes
    // no second link; the head is the same bytes.
    let head_bytes = completion_bytes(&app_root);
    let again = stopped_node_command(
        &b,
        &second_key,
        &["node", "reissue-registrations", "--confirm"],
    );
    assert!(again.status.success(), "{}", printed(&again));
    assert_eq!(completion_bytes(&app_root), head_bytes);
    assert_eq!(chain_links(&app_root).len(), 2);
    b.respawn_with(|_| {})
        .await
        .expect("the node boots after the re-issue");
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    b.stop_gracefully().await.expect("stop");
}

/// A holder whose grant was issued while the node was running is not in the
/// authority log, so the re-issue refuses it by code before it writes
/// anything: the registrations, the completion and the chain stay as they were.
#[tokio::test(flavor = "multi_thread")]
async fn a_holder_granted_online_is_refused_before_anything_is_written() {
    let OldNode {
        b,
        root_completion,
        online_key,
        _keys,
        ..
    } = node_before_the_rename().await;
    let app_root = b.state_path.clone();
    let registrations = registration_bytes(&app_root);
    let refused = stopped_node_command(
        &b,
        &online_key,
        &["node", "reissue-registrations", "--confirm"],
    );
    assert!(!refused.status.success(), "{}", printed(&refused));
    let text = printed(&refused);
    assert!(
        text.contains("completion_signer_grant_unrecorded"),
        "{text}"
    );
    assert!(
        text.contains("while the node was running"),
        "the refusal says an online grant cannot sign yet: {text}"
    );
    assert_eq!(registration_bytes(&app_root), registrations);
    assert_eq!(completion_bytes(&app_root), root_completion);
    assert!(chain_links(&app_root).is_empty());
}

/// The operator key rotates after the re-issue: the rotation reseals the
/// completion naming the new operator, the retired key still verifies what it
/// signed, and the node boots.
#[tokio::test(flavor = "multi_thread")]
async fn a_re_issued_node_boots_after_the_operator_key_rotates() {
    let OldNode {
        mut b,
        second_key,
        _keys,
        ..
    } = node_before_the_rename().await;
    let app_root = b.state_path.clone();
    let done = stopped_node_command(
        &b,
        &second_key,
        &["node", "reissue-registrations", "--confirm"],
    );
    assert!(done.status.success(), "{}", printed(&done));
    let before: Value = serde_json::from_slice(&completion_bytes(&app_root)).unwrap();
    // The client refuses a key inside the node's own state, so the operator
    // selects a copy held outside it.
    let operator_key = _keys.path().join("operator-copy.pem");
    std::fs::copy(operator_key_path(&b), &operator_key).expect("copy the operator key");
    std::fs::set_permissions(
        &operator_key,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("the copy is owner-only");
    let rotated = stopped_node_command(&b, &operator_key, &["node", "operator", "rotate"]);
    assert!(rotated.status.success(), "{}", printed(&rotated));
    let after: Value = serde_json::from_slice(&completion_bytes(&app_root)).unwrap();
    assert_ne!(
        before["body"]["operator_fingerprint"], after["body"]["operator_fingerprint"],
        "the rotation named the new operator"
    );
    b.respawn_with(|_| {})
        .await
        .expect("the node boots after the re-issue and the operator rotation");
    b.stop_gracefully().await.expect("stop");
}

/// The digest of every regular file under `app_root`, by its path relative to
/// the root.
fn file_digests(app_root: &Path) -> std::collections::BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, found: &mut std::collections::BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).expect("read a directory of the app root") {
            let entry = entry.expect("entry");
            let kind = entry.file_type().expect("file type");
            let path = entry.path();
            if kind.is_dir() {
                walk(root, &path, found);
            } else if kind.is_symlink() {
                // A link is recorded by where it points.
                let relative = path.strip_prefix(root).expect("under the root");
                let target = std::fs::read_link(&path).expect("read a link");
                found.insert(
                    relative.to_string_lossy().into_owned(),
                    format!("link:{}", target.display()),
                );
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).expect("under the root");
                found.insert(
                    relative.to_string_lossy().into_owned(),
                    lillux::sha256_hex(&std::fs::read(&path).expect("read a file")),
                );
            }
        }
    }
    let mut found = std::collections::BTreeMap::new();
    walk(app_root, app_root, &mut found);
    found
}

/// The paths added, removed or changed between two snapshots.
fn changed_files(
    before: &std::collections::BTreeMap<String, String>,
    after: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    before
        .keys()
        .chain(after.keys())
        .filter(|path| before.get(*path) != after.get(*path))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn completion_bytes(app_root: &Path) -> Vec<u8> {
    std::fs::read(app_root.join(".ryeos/config/onboarding/init-completion.json"))
        .expect("the init completion")
}

fn chain_links(app_root: &Path) -> Vec<String> {
    match std::fs::read_dir(app_root.join(".ryeos/config/onboarding/completion-chain")) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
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

fn reissue(app_root: &Path, home: &Path) -> Output {
    ryeos(
        app_root,
        home,
        &[
            "node",
            "reissue-registrations",
            "--app-root",
            text(app_root),
            "--confirm",
            "--json",
        ],
    )
}
