//! A node set up before the registrations re-issue existed, whose control
//! directory was then renamed from `.ai` to `.ryeos` by hand, keeps its key
//! and boots again: the first holder tops up the grant, the stopped-node
//! command re-issues each registration at the new root signed by the node's
//! own key, and the node's doctor passes.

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
/// holder's grant (and is shown not to touch the registrations), the command
/// re-points them, and the node starts, reads running and stops.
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

    // Without the top-up the command is refused, with the typed code and the
    // missing scope.
    let refused = reissue(&app_root, &home);
    assert!(!refused.status.success(), "{}", printed(&refused));
    let refusal = printed(&refused);
    assert!(
        refusal.contains(
            ryeos_node::offline_operation::contract::RefusalReason::ScopeNotGranted.code()
        ),
        "{refusal}"
    );
    assert!(refusal.contains(SCOPE), "{refusal}");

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

    // Doctor, with its bundle checks, passes.
    let doctor = ryeos(
        &app_root,
        &home,
        &["node", "doctor", "--app-root", text(&app_root), "--json"],
    );
    assert!(doctor.status.success(), "{}", printed(&doctor));

    // The node starts, reads running, and stops.
    let start = ryeos(&app_root, &home, &["start", "--app-root", text(&app_root)]);
    assert!(start.status.success(), "{}", printed(&start));
    let mut running = false;
    for _ in 0..60 {
        let status = ryeos(
            &app_root,
            &home,
            &["node", "status", "--json", "--app-root", text(&app_root)],
        );
        if let Ok(value) = serde_json::from_slice::<Value>(&status.stdout)
            && value.get("Running").is_some()
        {
            running = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let stopped = ryeos(&app_root, &home, &["stop", "--app-root", text(&app_root)]);
    assert!(running, "the node never read running");
    assert!(stopped.status.success(), "{}", printed(&stopped));
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    notes.push(format!("after the re-issue: {moved:?}"));
    println!("{}", notes.join("\n"));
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
