//! A node set up before a stopped-node command existed cannot run it until its
//! first holder tops up its grant: a bare init lists the missing capability
//! and writes nothing, an init with a digest of another list adds nothing, and
//! an init with the shown digest adds it, after which the command runs.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;

use serde_json::Value;

const SCOPE: &str = "ryeos.offline.node.reset.bundle-events";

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
    let digest = format!("sha256:{}", "a".repeat(64));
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

/// The first holder's grant, as the earlier release's init left it, is in the
/// authority log: log the file as it stands, as an offline grant operation does.
fn log_grant_as_it_stands(app_root: &Path) {
    let node =
        lillux::crypto::load_signing_key(&app_root.join(".ryeos/node/identity/private_key.pem"))
            .expect("the node's key");
    let holder = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path(),
    )
    .expect("the first holder's key");
    common::fast_fixture::log_grant_as_it_stands(app_root, &holder, &node)
        .expect("log the first holder's grant");
}

fn grant_file(app_root: &Path, holder: &str) -> Vec<u8> {
    std::fs::read(
        app_root
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{holder}.toml")),
    )
    .expect("the grant file")
}

fn reset(app_root: &Path, home: &Path) -> Output {
    ryeos(
        app_root,
        home,
        &["node", "reset", "bundle-events", "--confirm", "--json"],
    )
}

#[test]
fn a_node_set_up_before_a_command_existed_runs_it_after_the_first_holders_top_up() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let first = report(&init(&app_root, &home, None));
    let holder = first["user_key_fingerprint"].as_str().unwrap().to_owned();
    assert!(
        first.get("first_holder_scope_additions").is_none(),
        "a grant that lacks nothing shows no list: {first}"
    );
    drop_scope(&app_root, &holder);
    log_grant_as_it_stands(&app_root);
    let before = grant_file(&app_root, &holder);

    let refused = reset(&app_root, &home);
    assert!(!refused.status.success(), "{}", printed(&refused));
    assert!(printed(&refused).contains(SCOPE), "{}", printed(&refused));

    let shown = report(&init(&app_root, &home, None));
    let list = &shown["first_holder_scope_additions"];
    assert_eq!(list["applied"], false, "{shown}");
    assert_eq!(list["additions"].as_array().unwrap().len(), 1, "{shown}");
    assert_eq!(list["additions"][0]["scope"], SCOPE);
    assert_eq!(
        grant_file(&app_root, &holder),
        before,
        "a bare init adds nothing"
    );
    let digest = list["confirmation"].as_str().unwrap().to_owned();

    let wrong = init(&app_root, &home, Some(&"0".repeat(64)));
    assert!(!wrong.status.success(), "{}", printed(&wrong));
    assert!(
        printed(&wrong).contains("top_up_confirmation_mismatch"),
        "{}",
        printed(&wrong)
    );
    assert_eq!(grant_file(&app_root, &holder), before);

    let added = report(&init(&app_root, &home, Some(&digest)));
    assert_eq!(
        added["first_holder_scope_additions"]["applied"], true,
        "{added}"
    );
    assert_ne!(grant_file(&app_root, &holder), before);

    // The command is admitted now: it reaches its handler, which stops on
    // this node never having started, not on the grant's missing capability.
    let reset = reset(&app_root, &home);
    assert!(!printed(&reset).contains(SCOPE), "{}", printed(&reset));
    assert!(
        printed(&reset).contains("this node has never started"),
        "{}",
        printed(&reset)
    );
    let again = report(&init(&app_root, &home, None));
    assert!(
        again.get("first_holder_scope_additions").is_none(),
        "{again}"
    );
}

#[test]
fn a_node_set_up_before_the_authority_log_is_topped_up_and_the_log_starts_with_that_entry() {
    let dir = tempfile::tempdir().unwrap();
    let app_root = dir.path().join("node");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let first = report(&init(&app_root, &home, None));
    let holder = first["user_key_fingerprint"].as_str().unwrap().to_owned();
    drop_scope(&app_root, &holder);
    // The node as it stood before the log: no log, and a completion that
    // does not record one.
    crate::renamed_node_e2e::before_the_log(&app_root);

    let shown = report(&init(&app_root, &home, None));
    let digest = shown["first_holder_scope_additions"]["confirmation"]
        .as_str()
        .unwrap()
        .to_owned();
    let added = report(&init(&app_root, &home, Some(&digest)));
    assert_eq!(
        added["first_holder_scope_additions"]["applied"], true,
        "{added}"
    );

    let node_key =
        lillux::crypto::load_signing_key(&app_root.join(".ryeos/node/identity/private_key.pem"))
            .unwrap();
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &app_root,
        &node_key.public_key(),
    )
    .expect("the log the top-up started");
    assert_eq!(log.entries().len(), 1, "the top-up's entry starts the log");
    assert_eq!(
        log.entries()[0].envelope.kind,
        ryeos_node_runtime::act_applier::TOP_UP_KIND
    );
    let node = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key).unwrap();
    let window =
        ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy::load_offline(
            &app_root, &node,
        )
        .expect("the node's policy")
        .retention()
        .envelope_retention_secs;
    assert_eq!(
        log.head().expect("a head").body.envelope_window_secs,
        window,
        "the head carries the window the policy declares"
    );
    // The start's own check of the completion against what is on disk.
    ryeos_node::init::verify_init_completion(&app_root)
        .expect("the node's completion still stands after the top-up");
}
