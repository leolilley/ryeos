//! A first initialization writes the node's genesis and the grants it names;
//! a supplied operator key needs its custody stated, and a stated custody
//! that the node's own finding contradicts is refused.

use super::*;
use ryeos_node_runtime::condition::{Condition, KeyCustody};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

fn make_opts(state: &Path) -> InitOptions {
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

fn node_key(state: &Path) -> SigningKey {
    lillux::crypto::load_signing_key(&state.join(".ryeos/node/identity/private_key.pem"))
        .expect("node key")
}

fn held_key(dir: &Path) -> PathBuf {
    let path = dir.join("operator.pem");
    lillux::crypto::create_signing_key(&path).expect("held key");
    path
}

fn ceremony(supplied: SuppliedOperatorKey) -> InitOperatorCeremony {
    InitOperatorCeremony {
        profile: InitOperatorProfile::default(),
        entropy_contribution: None,
        supplied_key: Some(supplied),
    }
}

fn code(error: &anyhow::Error) -> String {
    let text = format!("{error:#}");
    text.split(": ")
        .find(|part| part.starts_with("genesis_") || part.starts_with("profile_genesis_role"))
        .unwrap_or(&text)
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn a_first_init_writes_its_genesis_and_grants_naming_only_roles() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let genesis = genesis::read_node_genesis(&state, &node.verifying_key())
        .unwrap()
        .expect("a first init writes a genesis");
    assert_eq!(genesis.node.role, "node-own");
    assert_eq!(
        genesis.node.key,
        format!("fp:{}", report.node_key_fingerprint)
    );
    assert_eq!(genesis.holders.len(), 1);
    let holder = &genesis.holders[0];
    assert_eq!(holder.key, format!("fp:{}", report.user_key_fingerprint));
    assert_eq!(holder.role, "full");
    assert_eq!(holder.custody, KeyCustody::NodeVolumeFile);

    let dir = state.join(".ryeos/node/auth/authorized_keys");
    let identity = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node).unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &report.user_key_fingerprint,
        &dir,
        &identity,
    )
    .unwrap()
    .expect("the operator's genesis grant");
    assert_eq!(grant.content.roles, ["full"]);
    assert!(grant.content.capabilities.is_empty());
    assert_eq!(
        grant.content.conditions,
        vec![Condition::Custody {
            accepted: vec![KeyCustody::NodeVolumeFile]
        }]
    );
    let own = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &report.node_key_fingerprint,
        &dir,
        &identity,
    )
    .unwrap()
    .expect("the node's own genesis grant");
    assert_eq!(own.content.roles, ["node-own"]);

    // The node's own finding gives the operator's key its custody, and the
    // genesis statement for it agrees.
    let trust = TrustStore::load_node_registry(&state).unwrap();
    assert_eq!(
        ryeos_node_runtime::condition::key_custody(
            &state,
            &report.node_key_fingerprint,
            &trust,
            &report.user_key_fingerprint
        ),
        Some((
            KeyCustody::NodeVolumeFile,
            ryeos_node_runtime::condition::CustodyProof::FoundByNode
        ))
    );
}

#[test]
fn a_run_over_an_initialized_node_writes_no_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let grant = state
        .join(".ryeos/node/auth/authorized_keys")
        .join(format!("{}.toml", report.user_key_fingerprint));
    fs::remove_file(&grant).unwrap();
    run_init(&make_opts(&state)).expect("init again");
    assert!(
        !grant.exists(),
        "a lost genesis grant is not written again by a later run"
    );
}

#[test]
fn a_supplied_key_needs_its_custody_stated() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let held = tempfile::tempdir().unwrap();
    let path = held_key(held.path());
    let supplied = SuppliedOperatorKey::read(&path, &state).unwrap();
    let error = run_init_with_operator_ceremony(&make_opts(&state), ceremony(supplied), |_| Ok(()))
        .unwrap_err();
    assert_eq!(code(&error), "genesis_holder_custody_missing", "{error:#}");
    assert!(
        !state.join(".ryeos/node/genesis.json").exists(),
        "nothing is written"
    );
}

#[test]
fn a_supplied_key_with_its_custody_stated_holds_the_full_role_stated_at_genesis() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let held = tempfile::tempdir().unwrap();
    let path = held_key(held.path());
    let supplied = SuppliedOperatorKey::read(&path, &state)
        .unwrap()
        .with_custody(KeyCustody::File);
    let report =
        run_init_with_operator_ceremony(&make_opts(&state), ceremony(supplied), |_| Ok(()))
            .expect("init with a supplied key");
    let genesis = genesis::read_node_genesis(&state, &node_key(&state).verifying_key())
        .unwrap()
        .unwrap();
    assert_eq!(genesis.holders[0].custody, KeyCustody::File);
    assert_eq!(genesis.holders[0].role, "full");
    let trust = TrustStore::load_node_registry(&state).unwrap();
    let custody = ryeos_node_runtime::condition::key_custody(
        &state,
        &report.node_key_fingerprint,
        &trust,
        &report.user_key_fingerprint,
    );
    assert_eq!(
        custody,
        Some((
            KeyCustody::File,
            ryeos_node_runtime::condition::CustodyProof::StatedAtGenesis
        ))
    );
    // The full role's custody condition accepts it.
    let full = Condition::Custody {
        accepted: vec![
            KeyCustody::File,
            KeyCustody::HardwareStore,
            KeyCustody::NodeVolumeFile,
        ],
    };
    full.judge(&ryeos_node_runtime::condition::RequestFacts {
        custody,
        ..Default::default()
    })
    .expect("a supplied file key is admitted under the full role");

    // A key genesis does not name gets no custody from it.
    assert_eq!(
        ryeos_node_runtime::condition::key_custody(
            &state,
            &report.node_key_fingerprint,
            &trust,
            &"c".repeat(64)
        ),
        None
    );
}

#[test]
fn a_stated_custody_the_node_finds_otherwise_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let held = tempfile::tempdir().unwrap();
    let path = held_key(held.path());
    // The same key is also the operator key file on the node's volume, so
    // the node finds it as node_volume_file; stating `file` contradicts it.
    let volume = ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path();
    fs::create_dir_all(volume.parent().unwrap()).unwrap();
    fs::copy(&path, &volume).unwrap();
    let supplied = SuppliedOperatorKey::read(&path, &state)
        .unwrap()
        .with_custody(KeyCustody::File);
    let error = run_init_with_operator_ceremony(&make_opts(&state), ceremony(supplied), |_| Ok(()))
        .unwrap_err();
    assert_eq!(
        code(&error),
        "genesis_custody_conflicts_with_node",
        "{error:#}"
    );
}

#[test]
fn a_profile_naming_a_role_no_installed_bundle_provides_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let trust = TrustStore::load_node_registry(&state).unwrap();
    let node = node_key(&state);
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path(),
    )
    .unwrap();
    // The check runs after the bundles are installed: `full` is installed
    // by now, and a role no bundle provides is refused by name.
    let first = |roles: Option<&ryeos_node_runtime::node_policy::generation::GenesisRoles>| {
        genesis::write_first_genesis(genesis::FirstGenesis {
            app_root: &state,
            roles,
            trust: &trust,
            node_key: &node,
            holder_key: &operator.verifying_key(),
            holder_custody: KeyCustody::NodeVolumeFile,
        })
    };
    let unknown = ryeos_node_runtime::node_policy::generation::GenesisRoles {
        first_holder: "no-such-role".to_owned(),
        node: "node-own".to_owned(),
    };
    let error = first(Some(&unknown)).unwrap_err();
    assert_eq!(code(&error), "profile_genesis_role_unknown", "{error:#}");
    let error = first(None).unwrap_err();
    assert_eq!(code(&error), "profile_genesis_role_missing", "{error:#}");
    let known = ryeos_node_runtime::node_policy::generation::GenesisRoles {
        first_holder: "full".to_owned(),
        node: "node-own".to_owned(),
    };
    first(Some(&known)).expect("the installed roles are accepted, and the same genesis kept");
}

#[test]
fn every_shipped_profile_names_genesis_roles_its_own_bundles_install() {
    let bundles = workspace_root().join("bundles");
    let profiles = bundles.join(".ryeos/node/init/profiles");
    let mut seen = 0;
    for entry in fs::read_dir(&profiles).expect("the shipped profiles") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        seen += 1;
        let raw = fs::read_to_string(&path).unwrap();
        let profile: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let roles = profile
            .genesis_roles
            .as_ref()
            .unwrap_or_else(|| panic!("{} names no genesis_roles", path.display()));
        for role in [&roles.first_holder, &roles.node] {
            assert!(
                profile.exact_bundles.iter().any(|bundle| bundles
                    .join(bundle)
                    .join(".ryeos/node/roles")
                    .join(format!("{role}.yaml"))
                    .is_file()),
                "{}: role `{role}` is in none of its bundles {:?}",
                path.display(),
                profile.exact_bundles
            );
        }
    }
    assert_eq!(seen, 16, "every shipped profile is read");
}
