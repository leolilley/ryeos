//! `ryeos init` is the act that carries a node across the `.ai` to `.ryeos`
//! rename: it refuses a root holding only the old directory (a fresh init
//! beside it would mint a second identity), and once the owner has renamed the
//! directory by hand, the first holder's confirmed init re-points every
//! registration at the new root with the node's own key, which is unchanged.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use serde_json::Value;

use super::renamed_node_e2e::before_the_log;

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
    init_selecting(true, None, app_root, home, confirm)
}

/// `init`: the first run, naming profile, host class and substrate image, or a
/// plain rerun that names none of them.
fn init_selecting(
    with_profile: bool,
    source: Option<&Path>,
    app_root: &Path,
    home: &Path,
    confirm: Option<&str>,
) -> Output {
    let bundles = source
        .map(Path::to_path_buf)
        .unwrap_or_else(|| common::workspace_root().join("bundles"));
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
        "--trust-file",
        text(&trust),
        "--confirm-plan",
        "--json",
    ];
    // The first init names the node's profile, host class and substrate
    // image, which a node keeps; a plain rerun names none of them and the
    // node's own record stands.
    if with_profile {
        args.extend([
            "--node-profile",
            "core",
            "--host-class",
            "local",
            "--substrate-image-digest",
            &digest,
            "--substrate-protocol",
            "1",
        ]);
    }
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

/// The registrations as a node set up before the rename wrote them: each
/// signed by the node's key, its `path` under the old `.ai` directory.
fn plant_old_registrations(
    app_root: &Path,
    foreign: Option<(&str, &lillux::crypto::Ed25519SigningKey)>,
) -> Vec<String> {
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
                match foreign {
                    Some((name, key))
                        if path
                            .file_stem()
                            .is_some_and(|stem| stem == std::ffi::OsStr::new(name)) =>
                    {
                        key
                    }
                    _ => node.signing_key(),
                },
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

/// The signer a registration's signature line names, and whether the line's
/// content hash is the digest of the body it signs.
fn registration_signer(path: &Path) -> (String, bool) {
    let content = std::fs::read_to_string(path).expect("registration");
    let header = lillux::signature::parse_signature_line(
        content.lines().next().expect("a signature line"),
        "#",
        None,
    )
    .expect("a signature line");
    let body = lillux::signature::strip_signature_lines_with_envelope(&content, "#", None);
    (
        header.signer_fingerprint,
        header.content_hash == lillux::sha256_hex(body.as_bytes()),
    )
}

/// Every registration is signed by `fingerprint` and covers its own body.
fn assert_signed_by(app_root: &Path, fingerprint: &str) {
    for entry in std::fs::read_dir(app_root.join(".ryeos/node/bundles")).expect("registrations") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            let (signer, covers_body) = registration_signer(&path);
            assert_eq!(
                signer,
                fingerprint,
                "{} is signed by another key",
                path.display()
            );
            assert!(
                covers_body,
                "{} signature line does not cover its body",
                path.display()
            );
        }
    }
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

#[test]
fn init_beside_a_root_with_only_the_old_directory_is_refused_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    report(&init(&app_root, &home, None));
    let node_fingerprint = fingerprint_of_key(&app_root);

    // The person has not yet renamed the directory: the root holds `.ai` only.
    std::fs::rename(app_root.join(".ryeos"), app_root.join(".ai")).unwrap();
    let before = file_digests(&app_root);

    let refused = init(&app_root, &home, None);
    assert!(!refused.status.success(), "{}", printed(&refused));
    let said = printed(&refused);
    assert!(said.contains("control_directory_superseded"), "{said}");
    assert!(said.contains("Rename .ai/ to .ryeos/"), "{said}");
    assert_eq!(
        changed_files(&before, &file_digests(&app_root)),
        Vec::<String>::new(),
        "a refused init wrote something: {said}"
    );
    assert!(
        !app_root.join(".ryeos").exists(),
        "no second control directory beside the old one: {said}"
    );

    // Renamed by hand, the same init runs and the node's key is the one it had.
    std::fs::rename(app_root.join(".ai"), app_root.join(".ryeos")).unwrap();
    report(&init(&app_root, &home, None));
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
}

#[test]
fn a_confirmed_init_re_points_every_registration_and_the_node_keeps_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    report(&init(&app_root, &home, None));
    let node_fingerprint = fingerprint_of_key(&app_root);
    // The node as it stood before the rename: registrations naming `.ai`, and
    // a node with no authority log yet, which the first holder's init records.
    plant_old_registrations(&app_root, None);
    before_the_log(&app_root);
    // The directory is `.ryeos` again after the by-hand rename; what makes the
    // node one from before the rename is that its registrations still name
    // `.ai/`, as the planted ones do.
    let planted = registration_paths(&app_root);
    assert!(
        planted.iter().all(|path| path.contains("/.ai/")),
        "{planted:?}"
    );

    // A bare init lists the top-up and changes nothing.
    let before = file_digests(&app_root);
    let shown = report(&init(&app_root, &home, None));
    let list = &shown["first_holder_scope_additions"];
    assert_eq!(list["applied"], false, "{shown}");
    // Every init holds the operator lock, which is not node state; nothing
    // else may move on a bare run, the signed public identity included.
    let moved_by_a_bare_init = changed_files(&before, &file_digests(&app_root))
        .into_iter()
        .filter(|path| path != ".ryeos/state/operator.lock")
        .collect::<Vec<_>>();
    assert_eq!(
        moved_by_a_bare_init,
        Vec::<String>::new(),
        "a bare init changed the node"
    );
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    assert_eq!(registration_paths(&app_root), planted);

    // The confirmed init reinstalls the bundles, which re-points each
    // registration at the `.ryeos` root, signed by the node's own key.
    let digest = list["confirmation"].as_str().unwrap().to_owned();
    let added = report(&init(&app_root, &home, Some(&digest)));
    assert_eq!(
        added["first_holder_scope_additions"]["applied"], true,
        "{added}"
    );
    let moved = registration_paths(&app_root);
    assert_eq!(moved.len(), planted.len(), "{moved:?}");
    assert!(
        moved.iter().all(|path| path.contains("/.ryeos/")),
        "init left registrations under the old directory: {moved:?}"
    );
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    assert_signed_by(&app_root, &node_fingerprint);

    // What the node's start verifies first, and the doctor.
    let verified = ryeos_node::init::verify_init_completion(&app_root);
    assert!(
        verified.is_ok(),
        "the node would not start after the confirmed init: {:#}",
        verified.unwrap_err()
    );
    let doctor = ryeos(
        &app_root,
        &home,
        &["node", "doctor", "--app-root", text(&app_root), "--json"],
    );
    assert!(doctor.status.success(), "{}", printed(&doctor));
}

#[test]
fn a_registration_signed_by_another_key_is_replaced_by_the_confirmed_init() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    report(&init(&app_root, &home, None));
    let node_fingerprint = fingerprint_of_key(&app_root);
    // One registration signed by a key that is not the node's own, naming the
    // old directory like the rest.
    let stranger = lillux::crypto::generate_signing_key();
    let planted_names = plant_old_registrations(&app_root, Some(("core", &stranger)));
    assert!(
        planted_names.iter().any(|name| name == "core.yaml"),
        "{planted_names:?}"
    );
    let (planted_signer, _) = registration_signer(&app_root.join(".ryeos/node/bundles/core.yaml"));
    assert_ne!(
        planted_signer, node_fingerprint,
        "the plant is another key's"
    );
    before_the_log(&app_root);

    let shown = report(&init(&app_root, &home, None));
    let digest = shown["first_holder_scope_additions"]["confirmation"]
        .as_str()
        .unwrap()
        .to_owned();
    let confirmed = init(&app_root, &home, Some(&digest));
    // The reinstall replaces it: no registration is left signed as if it were
    // the node's own, or by another key, and none names the old directory.
    assert!(confirmed.status.success(), "{}", printed(&confirmed));
    assert_signed_by(&app_root, &node_fingerprint);
    assert!(
        registration_paths(&app_root)
            .iter()
            .all(|path| path.contains("/.ryeos/")),
        "{:?}",
        registration_paths(&app_root)
    );
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
}

/// Record the registrations now on disk in the init completion, signed again
/// by the operator's key and sealed by the node, as the completion a node
/// wrote after the last registration was made.
fn pin_registrations_in_completion(app_root: &Path) {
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
    let mut digests = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(app_root.join(".ryeos/node/bundles")).expect("registrations") {
        let file = entry.expect("entry").path();
        if file.extension().is_some_and(|ext| ext == "yaml") {
            digests.insert(
                file.file_stem().unwrap().to_string_lossy().into_owned(),
                lillux::sha256_hex(&std::fs::read(&file).expect("registration")),
            );
        }
    }
    document["body"]["registration_digests"] = serde_json::json!(digests);
    let canonical = lillux::canonical_json(&document["body"]).expect("the canonical body");
    let sign = |key: &lillux::crypto::Ed25519SigningKey| {
        ryeos_node::offline_operation::contract::encode_signature(&key.sign(canonical.as_bytes()))
    };
    document["signature"] = serde_json::json!(sign(&operator));
    document["node_seal"] = serde_json::json!(sign(node.signing_key()));
    std::fs::write(&path, serde_json::to_vec_pretty(&document).unwrap())
        .expect("write the completion");
}

/// Copy a directory tree, files and directories alone.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A source directory holding only the bundle the `core` profile selects. A
/// plain rerun installs every bundle its source holds, so it is given the
/// bundle the first init installed and no other.
fn core_only_source(dir: &Path) -> std::path::PathBuf {
    let source = dir.join("core-only-source");
    copy_tree(
        &common::workspace_root().join("bundles/core"),
        &source.join("core"),
    );
    source
}

/// The registration file's body: every line after its signature line.
fn registration_body(path: &Path) -> String {
    let text = std::fs::read_to_string(path).expect("registration");
    text.split_once('\n').expect("a body").1.to_owned()
}

#[test]
fn a_bundle_installed_after_genesis_is_re_pointed_by_a_confirmed_init_without_a_profile() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    report(&init(&app_root, &home, None));
    let node_fingerprint = fingerprint_of_key(&app_root);
    before_the_log(&app_root);

    // A bundle the owner installed after the node was set up: a directory
    // under `.ryeos/bundles` and a registration the node signed that still
    // names the old `.ai` directory. The completion records it as it stands.
    let root = std::fs::canonicalize(&app_root).expect("app root");
    copy_tree(
        &common::workspace_root().join("bundles/knowledge"),
        &root.join(".ryeos/bundles/knowledge"),
    );
    let node = ryeos_node_runtime::identity::NodeIdentity::load(
        &app_root.join(".ryeos/node/identity/private_key.pem"),
    )
    .expect("the node's identity");
    let old = root.join(".ai/bundles/knowledge");
    let registration = app_root.join(".ryeos/node/bundles/knowledge.yaml");
    std::fs::write(
        &registration,
        lillux::signature::sign_content(
            &format!("kind: node\npath: {}\n", old.display()),
            node.signing_key(),
            "#",
            None,
        ),
    )
    .unwrap();
    pin_registrations_in_completion(&app_root);
    let new = root.join(".ryeos/bundles/knowledge");

    // A bare init lists the move and changes nothing.
    let source = core_only_source(dir.path());
    let before = file_digests(&app_root);
    let shown = report(&init_selecting(
        false,
        Some(&source),
        &app_root,
        &home,
        None,
    ));
    assert_eq!(
        shown["registrations_re_pointed"],
        serde_json::json!([{
            "name": "knowledge",
            "from": old.to_str().unwrap(),
            "to": new.to_str().unwrap(),
        }]),
        "{shown}"
    );
    let list = &shown["first_holder_scope_additions"];
    assert_eq!(list["applied"], false, "{shown}");
    let moved_by_a_bare_init = changed_files(&before, &file_digests(&app_root))
        .into_iter()
        .filter(|path| path != ".ryeos/state/operator.lock")
        .collect::<Vec<_>>();
    assert_eq!(
        moved_by_a_bare_init,
        Vec::<String>::new(),
        "a bare init changed the node"
    );

    // The confirmed init moves only the path, signed by the node's own key.
    let body_before = registration_body(&registration);
    let digest = list["confirmation"].as_str().unwrap().to_owned();
    let added = report(&init_selecting(
        false,
        Some(&source),
        &app_root,
        &home,
        Some(&digest),
    ));
    assert_eq!(
        added["first_holder_scope_additions"]["applied"], true,
        "{added}"
    );
    assert_eq!(
        registration_body(&registration),
        body_before.replace(old.to_str().unwrap(), new.to_str().unwrap())
    );
    assert_eq!(fingerprint_of_key(&app_root), node_fingerprint);
    assert_signed_by(&app_root, &node_fingerprint);
    assert!(
        registration_paths(&app_root)
            .iter()
            .all(|path| path.contains("/.ryeos/")),
        "{:?}",
        registration_paths(&app_root)
    );
    let verified = ryeos_node::init::verify_init_completion(&app_root);
    assert!(
        verified.is_ok(),
        "the node would not start after the confirmed init: {:#}",
        verified.unwrap_err()
    );
}
