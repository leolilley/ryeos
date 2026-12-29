//! The `launch_trust` admission on a node `ryeos init` set up: the node's own
//! genesis grant is not another party while it is the file genesis wrote.

use super::*;
use ryeos_node_runtime::launch_trust_admit::{AdmitEnd, admit_end};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

fn options(state: &Path) -> InitOptions {
    InitOptions {
        app_root: state.to_path_buf(),
        bind: None,
        uds_path: None,
        source_dir: workspace_root().join("bundles"),
        trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
        node_profile: Some("standard".to_owned()),
        host_class: Some("local".to_owned()),
        substrate_identity: Some(
            SubstrateIdentity::new(
                format!("sha256:{}", "1".repeat(64)),
                1,
                Some("standard".to_owned()),
                Some("local".to_owned()),
            )
            .unwrap(),
        ),
        replace_node_policy_generation: false,
        policy_carry: Default::default(),
        replace_substrate_identity: false,
        confirm_substrate_identity_replacement: false,
        invalidate_bindings: Vec::new(),
        skip_preflight: true,
    }
}

fn grants(state: &Path) -> PathBuf {
    state.join(".ryeos/node/auth/authorized_keys")
}

#[test]
fn a_node_made_by_init_keeps_the_admission_in_force() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&options(&state)).expect("init");
    // The node holds two grants from its first run: the operator's and its own.
    let held = std::fs::read_dir(grants(&state))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "toml"))
        .count();
    assert_eq!(held, 2);
    assert!(
        grants(&state)
            .join(format!("{}.toml", report.node_key_fingerprint))
            .is_file()
    );
    assert_eq!(admit_end(&state, &grants(&state)), None);
}

#[test]
fn a_node_grant_that_changed_since_genesis_ends_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&options(&state)).expect("init");
    let own = grants(&state).join(format!("{}.toml", report.node_key_fingerprint));
    let mut bytes = std::fs::read(&own).unwrap();
    bytes.extend_from_slice(b"\n# re-issued\n");
    std::fs::write(&own, bytes).unwrap();
    assert_eq!(
        admit_end(&state, &grants(&state)),
        Some(AdmitEnd::ForeignGrant)
    );
}

#[test]
fn a_third_keys_grant_still_ends_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&options(&state)).expect("init");
    std::fs::write(
        grants(&state).join(format!("{}.toml", lillux::sha256_hex(b"third"))),
        "",
    )
    .unwrap();
    assert_eq!(
        admit_end(&state, &grants(&state)),
        Some(AdmitEnd::ForeignGrant)
    );
}

#[test]
fn the_admission_still_holds_after_the_log_trims_both_windows() {
    use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&options(&state)).expect("init");
    let node_key =
        lillux::crypto::load_signing_key(&state.join(".ryeos/node/identity/private_key.pem"))
            .expect("node key");
    let genesis =
        ryeos_node_runtime::node_genesis::read_node_genesis(&state, &node_key.public_key())
            .unwrap()
            .expect("genesis record");
    // Ten years on, with one-second windows: every body and every envelope
    // the trim may drop is dropped, behind a checkpoint.
    let lock = StateLock::acquire(&default_lock_path(&state)).unwrap();
    let report = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: &state,
        held: &lock,
        node_key: &node_key,
        retention: Some(&ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 1,
            envelope_retention_secs: 1,
            max_bytes: u64::MAX,
        }),
        now: lillux::time::unix_secs_now() + 10 * 365 * 86_400,
    }
    .checkpoint(&genesis.node.identity)
    .unwrap();
    assert!(
        report.checkpoint.is_some(),
        "the trim dropped envelopes behind a checkpoint"
    );
    drop(lock);
    let log =
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(&state, &node_key.public_key())
            .unwrap();
    assert!(
        log.entries()
            .iter()
            .all(|entry| entry.envelope.kind != ryeos_node_runtime::act_applier::GENESIS_GRANT_KIND),
        "no genesis entry is left among the live entries"
    );
    assert_eq!(admit_end(&state, &grants(&state)), None);
}
