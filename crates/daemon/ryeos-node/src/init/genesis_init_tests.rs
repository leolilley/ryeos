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

pub(super) fn make_opts(state: &Path) -> InitOptions {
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

fn node_key(state: &Path) -> Ed25519SigningKey {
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
        holders: Vec::new(),
        node_name: None,
        confirm_first_holder_scope_additions: None,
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
    let genesis = genesis::read_node_genesis(&state, &node.public_key())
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
    assert_eq!(
        grant.content.capabilities,
        super::genesis::first_holder_offline_capabilities()
    );
    // The rule is the full role's custody condition, as its item says.
    assert_eq!(
        grant.content.conditions,
        vec![Condition::Custody {
            accepted: vec![
                KeyCustody::File,
                KeyCustody::HardwareStore,
                KeyCustody::NodeVolumeFile,
            ],
        }]
    );
    assert_eq!(grant.issued.custody, Some(KeyCustody::NodeVolumeFile));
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
            &report.user_key_fingerprint,
            None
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
    let completion_before = fs::read(init_completion_path(&state)).unwrap();
    fs::remove_file(&grant).unwrap();
    // The later run reads the completion first, and its signer is judged
    // against the grant it holds now: none.
    let refused = run_init(&make_opts(&state)).expect_err("a key with no grant signs nothing");
    assert!(
        format!("{refused:#}").contains(super::root_judgement::SIGNER_UNRECORDED),
        "{refused:#}"
    );
    assert!(
        !grant.exists(),
        "a lost genesis grant is not written again by a later run"
    );
    assert_eq!(
        fs::read(init_completion_path(&state)).unwrap(),
        completion_before,
        "a refused run leaves the earlier completion as it was"
    );
    // The completion is the key's root, judged by the grant the key holds
    // now: with the grant gone, the node names the cure and does not boot.
    let boot = verify_init_completion(&state)
        .expect_err("a root signed by a key that holds no grant is not read");
    assert!(
        format!("{boot:#}").contains("completion_root_signer_unrecorded"),
        "{boot:#}"
    );
}

#[test]
fn a_run_over_an_initialized_node_by_a_key_holding_its_grant_reseals_and_writes_no_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let grant = state
        .join(".ryeos/node/auth/authorized_keys")
        .join(format!("{}.toml", report.user_key_fingerprint));
    let grant_before = fs::read(&grant).unwrap();
    let again = run_init(&make_opts(&state)).expect("init again by the key holding its grant");
    assert_eq!(again.user_key_fingerprint, report.user_key_fingerprint);
    assert_eq!(
        fs::read(&grant).unwrap(),
        grant_before,
        "no grant is written"
    );
    // The new completion is the key's, judged against its grant, and sealed
    // by the node.
    let document: serde_json::Value =
        serde_json::from_slice(&fs::read(init_completion_path(&state)).unwrap()).unwrap();
    assert_eq!(document["body"]["authority"]["signed_by"], "key");
    assert_eq!(
        document["body"]["authority"]["key_fingerprint"],
        report.user_key_fingerprint
    );
    assert!(document["node_seal"].is_string(), "{document:#}");
    verify_init_completion(&state)
        .expect("the new completion verifies")
        .expect("completion present");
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
    let genesis = genesis::read_node_genesis(&state, &node_key(&state).public_key())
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
        None,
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
            &"c".repeat(64),
            None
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
    as_if_first_run_crashed(&state);
    let trust = TrustStore::load_node_registry(&state).unwrap();
    let node = node_key(&state);
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path(),
    )
    .unwrap();
    let state_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(&state),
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
            holder_key: &operator.public_key(),
            holder_custody: KeyCustody::NodeVolumeFile,
            extra_holders: &[],
            state_lock: &state_lock,
            log_retention: test_retention(),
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
fn a_first_holder_signs_a_delegation_of_thirty_days_under_the_installed_full_role() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(&state)).unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &report.user_key_fingerprint,
        &state.join(".ryeos/node/auth/authorized_keys"),
        &identity,
    )
    .unwrap()
    .expect("the operator's genesis grant");
    // The roles the grant names, read from the installed role items the way a
    // request reads them: the limit that comes with the delegate capability is
    // the one the shipped `full` role declares.
    let roles: Vec<_> = grant
        .content
        .roles
        .iter()
        .map(|name| {
            let role = genesis::read_installed_role(&state, name).unwrap();
            role.refuse_undeclared_limits().unwrap();
            role
        })
        .collect();
    let limit = ryeos_node_runtime::remote_delegation::delegation_limit(&roles)
        .expect("a first holder's grant can delegate");
    assert_eq!(limit.secs, 2_592_000);
    assert_eq!(limit.role, "full");
}

#[test]
fn a_first_init_writes_one_log_entry_per_genesis_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let genesis = genesis::read_node_genesis(&state, &node.public_key())
        .unwrap()
        .expect("a genesis");
    let log =
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(&state, &node.public_key())
            .unwrap();
    let subjects: Vec<_> = log
        .entries()
        .iter()
        .filter(|entry| entry.envelope.kind == genesis::GENESIS_GRANT_KIND)
        .map(|entry| {
            let body = entry.body.as_ref().expect("a kept body");
            assert_eq!(body.actor, genesis.node.identity);
            body.subject.clone().expect("a subject")
        })
        .collect();
    let mut expected = vec![genesis.node.identity.clone()];
    expected.extend(genesis.holders.iter().map(|holder| holder.identity.clone()));
    assert_eq!(subjects, expected);
    // The grants come first; what follows is init's admission of the bundles.
    assert!(
        log.entries()[expected.len()..]
            .iter()
            .all(|entry| entry.envelope.kind
                == ryeos_node_runtime::bundle_admission::BUNDLE_INSTALL_KIND)
    );
    assert_eq!(log.head().unwrap().body.seq, log.entries().len() as u64);
    // Each entry's after is the digest of the grant file it issued.
    let keys = std::iter::once(&genesis.node.key).chain(genesis.holders.iter().map(|h| &h.key));
    for (entry, key) in log.entries().iter().zip(keys) {
        let file = state
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{}.toml", key.strip_prefix("fp:").unwrap()));
        let body = entry.body.as_ref().unwrap();
        assert_eq!(body.before, None);
        assert_eq!(
            body.after.as_deref(),
            Some(lillux::cas::sha256_hex(&fs::read(&file).unwrap()).as_str())
        );
    }
}

fn test_retention() -> ryeos_node_runtime::authority_log::trim::Retention {
    ryeos_node_runtime::authority_log::trim::Retention {
        body_retention_secs: 86_400,
        envelope_retention_secs: 86_400,
        max_bytes: 1 << 20,
    }
}

/// Keep only the first `keep` lines of the authority log and drop its head,
/// as a crash between appends leaves it.
fn cut_authority_log(state: &Path, keep: usize) {
    let dir = ryeos_node_runtime::authority_log::authority_log_dir(state);
    let log = fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let kept: String = log
        .lines()
        .take(keep)
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(dir.join("log.jsonl"), kept).unwrap();
    fs::remove_file(dir.join("head.json")).unwrap();
}

/// Take back a node's first-run completion, as a first run that crashed
/// before completing leaves it: genesis is admitted only then.
fn as_if_first_run_crashed(state: &Path) {
    fs::remove_file(state.join(".ryeos/config/onboarding/init-completion.json")).unwrap();
    // The crash came before init admitted any bundle, so the log holds only
    // the genesis grants.
    let dir = ryeos_node_runtime::authority_log::authority_log_dir(state);
    let log = fs::read_to_string(dir.join("log.jsonl")).unwrap();
    let genesis = log
        .lines()
        .take_while(|line| line.contains(genesis::GENESIS_GRANT_KIND))
        .count();
    cut_authority_log(state, genesis);
    rewrite_genesis_log(state).unwrap();
}

fn rewrite_genesis_log(state: &Path) -> Result<()> {
    let node = node_key(state);
    let genesis = genesis::read_node_genesis(state, &node.public_key())
        .unwrap()
        .expect("a genesis");
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(state),
    )
    .unwrap();
    genesis::write_genesis_log(
        state,
        &lock,
        &node,
        &test_retention(),
        &genesis,
        &state.join(".ryeos/node/auth/authorized_keys"),
    )
}

#[test]
fn a_resumed_genesis_appends_the_grants_its_log_lacks_and_refuses_a_foreign_log() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    as_if_first_run_crashed(&state);
    let node = node_key(&state);
    let read = || {
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(&state, &node.public_key())
            .unwrap()
    };
    let full: Vec<_> = read()
        .entries()
        .iter()
        .map(|entry| entry.body.clone().unwrap().subject)
        .collect();
    assert!(full.len() >= 2, "a node grant and a holder grant");

    // A log holding only the node's entry gains the holders' entries.
    cut_authority_log(&state, 1);
    rewrite_genesis_log(&state).expect("a resume appends what is missing");
    let resumed: Vec<_> = read()
        .entries()
        .iter()
        .map(|entry| entry.body.clone().unwrap().subject)
        .collect();
    assert_eq!(resumed, full);
    // A run over a whole log appends nothing.
    rewrite_genesis_log(&state).unwrap();
    assert_eq!(read().entries().len(), full.len());

    // A log that does not start with this node's genesis grants is refused.
    let dir = ryeos_node_runtime::authority_log::authority_log_dir(&state);
    fs::remove_dir_all(&dir).unwrap();
    {
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let mut log = ryeos_node_runtime::authority_log::AuthorityLog::open(
            &state,
            &lock,
            &node,
            &test_retention(),
            1_000,
        )
        .unwrap();
        log.append(
            &lock,
            &node,
            &test_retention(),
            1_000,
            genesis::GENESIS_GRANT_KIND,
            ryeos_node_runtime::authority_log::Body {
                actor: full[0].clone().unwrap(),
                subject: full[1].clone(),
                act: serde_json::json!({"issue": "genesis", "key": "fp:other", "role": "full"}),
                before: None,
                after: None,
            },
        )
        .unwrap();
    }
    let error = format!("{:#}", rewrite_genesis_log(&state).unwrap_err());
    assert!(error.contains("authority_log_genesis_mismatch"), "{error}");
}

#[test]
fn a_first_run_resumed_as_init_runs_keeps_every_logged_digest_true() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    as_if_first_run_crashed(&state);
    let node = node_key(&state);
    let genesis = genesis::read_node_genesis(&state, &node.public_key())
        .unwrap()
        .expect("a genesis");
    let grant_file = |key: &str| {
        state
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{}.toml", key.strip_prefix("fp:").unwrap()))
    };
    // A crash after the node's entry was logged: the resume writes the
    // grants and then completes the log, as first run does.
    cut_authority_log(&state, 1);
    let node_grant = fs::read(grant_file(&genesis.node.key)).unwrap();
    // A later second, so a grant written again would differ.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    {
        let trust = TrustStore::load_node_registry(&state).unwrap();
        let operator = lillux::crypto::load_signing_key(
            &ryeos_engine::roots::RuntimeRoot::new(state.clone()).operator_signing_key_path(),
        )
        .unwrap();
        let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
            &ryeos_node_runtime::state_lock::default_lock_path(&state),
        )
        .unwrap();
        let roles = ryeos_node_runtime::node_policy::generation::GenesisRoles {
            first_holder: "full".to_owned(),
            node: "node-own".to_owned(),
        };
        genesis::write_first_genesis(genesis::FirstGenesis {
            app_root: &state,
            roles: Some(&roles),
            trust: &trust,
            node_key: &node,
            holder_key: &operator.public_key(),
            holder_custody: KeyCustody::NodeVolumeFile,
            extra_holders: &[],
            state_lock: &lock,
            log_retention: test_retention(),
        })
        .expect("the resume completes");
    }
    assert_eq!(
        fs::read(grant_file(&genesis.node.key)).unwrap(),
        node_grant,
        "a grant the log already names is kept as written"
    );
    let log =
        ryeos_node_runtime::authority_log::AuthorityLog::open_read(&state, &node.public_key())
            .unwrap();
    let keys: Vec<_> = std::iter::once(&genesis.node.key)
        .chain(genesis.holders.iter().map(|holder| &holder.key))
        .collect();
    assert_eq!(log.entries().len(), keys.len());
    for (entry, key) in log.entries().iter().zip(keys) {
        assert_eq!(
            entry.body.as_ref().unwrap().after.as_deref(),
            Some(lillux::cas::sha256_hex(&fs::read(grant_file(key)).unwrap()).as_str()),
            "the entry for {key} names its grant file's digest"
        );
    }
}

#[test]
fn the_genesis_rule_is_read_from_the_installed_role_item() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let full = genesis::read_installed_role(&state, "full").unwrap();
    assert_eq!(
        genesis::first_holder_custody_rule(&full).unwrap(),
        Some(Condition::Custody {
            accepted: vec![
                KeyCustody::File,
                KeyCustody::HardwareStore,
                KeyCustody::NodeVolumeFile,
            ],
        })
    );
    // A role planted in an installed bundle with another list gives that
    // list.
    let bundle = super::installed_bundle_names(&state)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let installed = state
        .join(ryeos_engine::AI_DIR)
        .join("bundles")
        .join(bundle);
    assert!(
        fs::symlink_metadata(&installed).unwrap().is_dir(),
        "an installed bundle is a copy under the app root"
    );
    let roles = installed.join(ryeos_engine::AI_DIR).join("node/roles");
    fs::create_dir_all(&roles).unwrap();
    fs::write(
        roles.join("planted.yaml"),
        "capabilities:\n  - name: \"*\"\n    scope: any\n    conditions:\n      - fact: custody\n        accepted: [hardware_store]\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
    )
    .unwrap();
    let planted = genesis::read_installed_role(&state, "planted").unwrap();
    assert_eq!(
        genesis::first_holder_custody_rule(&planted).unwrap(),
        Some(Condition::Custody {
            accepted: vec![KeyCustody::HardwareStore]
        })
    );
    let error = genesis::read_installed_role(&state, "no-such-role").unwrap_err();
    assert_eq!(code(&error), "profile_genesis_role_unknown", "{error:#}");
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

fn public_key_file(dir: &Path, name: &str, seed: u8) -> (PathBuf, Ed25519SigningKey) {
    let key = Ed25519SigningKey::from_seed(&[seed; 32]);
    let path = dir.join(name);
    fs::write(&path, key.public_key().to_public_key_pem().unwrap()).unwrap();
    (path, key)
}

fn holders_ceremony(holders: Vec<genesis::GenesisHolderKey>) -> InitOperatorCeremony {
    InitOperatorCeremony {
        profile: InitOperatorProfile::default(),
        entropy_contribution: None,
        supplied_key: None,
        holders,
        node_name: None,
        confirm_first_holder_scope_additions: None,
    }
}

#[test]
fn a_first_init_naming_a_second_holder_writes_a_full_grant_for_each_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let keys = tempfile::tempdir().unwrap();
    let (path, second) = public_key_file(keys.path(), "second.pem", 0x51);
    let holder =
        genesis::GenesisHolderKey::read(&format!("{}=hardware_store", path.display()), &state)
            .unwrap();
    let report =
        run_init_with_operator_ceremony(&make_opts(&state), holders_ceremony(vec![holder]), |_| {
            Ok(())
        })
        .expect("init with a second holder");
    let node = node_key(&state);
    let genesis = genesis::read_node_genesis(&state, &node.public_key())
        .unwrap()
        .unwrap();
    assert_eq!(genesis.holders.len(), 2);
    let second_fp = compute_fingerprint(&second.public_key());
    let entry = &genesis.holders[1];
    assert_eq!(entry.key, format!("fp:{second_fp}"));
    assert_eq!(entry.role, "full");
    assert_eq!(entry.custody, KeyCustody::HardwareStore);
    // The second holder is its key's own identity, not the first holder's.
    assert_eq!(
        entry.identity,
        ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(&second_fp)
            .unwrap()
            .principal
    );
    assert_ne!(entry.identity, genesis.holders[0].identity);
    let dir = state.join(".ryeos/node/auth/authorized_keys");
    let identity = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node).unwrap();
    for fingerprint in [&report.user_key_fingerprint, &second_fp] {
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
            fingerprint,
            &dir,
            &identity,
        )
        .unwrap()
        .expect("a genesis grant for each holder");
        assert_eq!(grant.content.roles, ["full"]);
    }
}

#[test]
fn a_holder_key_file_that_is_not_an_ed25519_public_key_is_refused() {
    let state = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let read = |path: &Path, custody: &str| {
        genesis::GenesisHolderKey::read(&format!("{}={custody}", path.display()), state.path())
    };
    let garbage = keys.path().join("garbage.pem");
    fs::write(
        &garbage,
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
    )
    .unwrap();
    let error = read(&garbage, "file").unwrap_err();
    assert_eq!(code(&error), "genesis_holder_key_invalid", "{error:#}");
    // A private key file is not a public key.
    let private = keys.path().join("private.pem");
    lillux::crypto::create_signing_key(&private).unwrap();
    let error = read(&private, "file").unwrap_err();
    assert_eq!(code(&error), "genesis_holder_key_invalid", "{error:#}");
    let (good, _) = public_key_file(keys.path(), "good.pem", 0x52);
    let error = read(&good, "unknown").unwrap_err();
    assert_eq!(code(&error), "genesis_holder_custody_missing", "{error:#}");
    let error = read(&good, "node_volume_file").unwrap_err();
    assert_eq!(
        code(&error),
        "genesis_custody_conflicts_with_node",
        "{error:#}"
    );
    let error = genesis::GenesisHolderKey::read("relative.pem=file", state.path()).unwrap_err();
    assert_eq!(code(&error), "genesis_holder_key_path_invalid", "{error:#}");
    read(&good, "file").expect("an SPKI Ed25519 public key with a custody");
}

#[test]
fn a_holder_named_twice_or_equal_to_the_first_holder_is_refused() {
    let keys = tempfile::tempdir().unwrap();
    let (path, _) = public_key_file(keys.path(), "twice.pem", 0x53);
    let spec = format!("{}=file", path.display());

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let twice = vec![
        genesis::GenesisHolderKey::read(&spec, &state).unwrap(),
        genesis::GenesisHolderKey::read(&spec, &state).unwrap(),
    ];
    let error =
        run_init_with_operator_ceremony(&make_opts(&state), holders_ceremony(twice), |_| Ok(()))
            .unwrap_err();
    assert_eq!(code(&error), "genesis_holder_duplicate", "{error:#}");

    // The first holder's own key named again as a holder.
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let held = tempfile::tempdir().unwrap();
    let operator_path = held_key(held.path());
    let operator = lillux::crypto::load_signing_key(&operator_path).unwrap();
    let (again, _) = {
        let path = keys.path().join("operator-public.pem");
        fs::write(&path, operator.public_key().to_public_key_pem().unwrap()).unwrap();
        (path, ())
    };
    let mut ceremony = holders_ceremony(vec![
        genesis::GenesisHolderKey::read(&format!("{}=file", again.display()), &state).unwrap(),
    ]);
    ceremony.supplied_key = Some(
        SuppliedOperatorKey::read(&operator_path, &state)
            .unwrap()
            .with_custody(KeyCustody::File),
    );
    let error =
        run_init_with_operator_ceremony(&make_opts(&state), ceremony, |_| Ok(())).unwrap_err();
    assert_eq!(code(&error), "genesis_holder_duplicate", "{error:#}");
}

#[test]
fn a_profile_that_omits_an_authority_change_field_makes_init_refuse_naming_it() {
    let source_tree = tempfile::tempdir().unwrap();
    let source = source_tree.path().join("source");
    fs::create_dir_all(&source).unwrap();
    for entry in fs::read_dir(workspace_root().join("bundles")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if entry.path().is_dir() && !name.to_string_lossy().starts_with('.') {
            crate::bundle_install::replace::copy_dir_recursive(&entry.path(), &source.join(&name))
                .unwrap();
        }
    }
    crate::bundle_install::replace::copy_dir_recursive(
        &workspace_root().join("bundles/.ryeos"),
        &source.join(".ryeos"),
    )
    .unwrap();
    let profile_path = source.join(".ryeos/node/init/profiles/standard.yaml");
    let body =
        lillux::signature::strip_signature_lines(&fs::read_to_string(&profile_path).unwrap());
    let key =
        lillux::crypto::load_signing_key(&workspace_root().join(".dev-keys/PUBLISHER_DEV.pem"))
            .unwrap();
    for field in [
        "run_on_grant_narrowing",
        "node_may_be_sealed",
        "one_key_change_delay_secs",
    ] {
        let without: String = body
            .lines()
            .filter(|line| !line.trim_start().starts_with(&format!("{field}:")))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(without, body, "{field} is stated by the shipped profile");
        fs::write(
            &profile_path,
            lillux::signature::sign_content(&without, &key, "#", None),
        )
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = make_opts(&tmp.path().join("state"));
        opts.source_dir = source.clone();
        let error = run_init(&opts).unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!("authority_change_field_missing: {field}")),
            "{field}: {error:#}"
        );
    }
}

fn named_ceremony(name: &str) -> InitOperatorCeremony {
    InitOperatorCeremony {
        profile: InitOperatorProfile::default(),
        entropy_contribution: None,
        supplied_key: None,
        holders: Vec::new(),
        node_name: Some(name.to_owned()),
        confirm_first_holder_scope_additions: None,
    }
}

fn public_identity(state: &Path) -> ryeos_node_runtime::identity::PublicIdentityDoc {
    ryeos_node_runtime::identity::NodeIdentity::load_public_identity(
        &state.join(".ryeos/node/identity/public-identity.json"),
    )
    .unwrap()
}

#[test]
fn a_first_init_with_a_name_signs_it_into_the_public_identity_and_a_rerun_keeps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init_with_operator_ceremony(&make_opts(&state), named_ceremony("kitchen"), |_| Ok(()))
        .expect("init");
    let doc = public_identity(&state);
    assert_eq!(doc.node_name.as_deref(), Some("kitchen"));
    doc.verified_fingerprint().unwrap();

    run_init(&make_opts(&state)).expect("a rerun");
    let doc = public_identity(&state);
    assert_eq!(doc.node_name.as_deref(), Some("kitchen"));
    doc.verified_fingerprint().unwrap();
}

#[test]
fn a_first_init_without_a_name_records_none() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    assert_eq!(public_identity(&state).node_name, None);
}

#[test]
fn an_invalid_name_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let error = run_init_with_operator_ceremony(
        &make_opts(&state),
        named_ceremony("Not Valid"),
        |_| Ok(()),
    )
    .expect_err("a name outside the format rule");
    assert!(
        format!("{error:#}").contains("node_name_invalid"),
        "{error:#}"
    );
    assert!(
        !state
            .join(".ryeos/node/identity/public-identity.json")
            .exists()
    );
}

#[test]
fn a_name_given_to_an_already_initialized_node_is_refused_naming_the_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let error =
        run_init_with_operator_ceremony(&make_opts(&state), named_ceremony("kitchen"), |_| Ok(()))
            .expect_err("a name on a rerun");
    assert!(
        format!("{error:#}").contains("node_name_after_first_run"),
        "{error:#}"
    );
    assert_eq!(public_identity(&state).node_name, None);
}

#[test]
fn an_init_admits_the_commands_of_every_installed_bundle_and_an_upgrade_restores_lost_records() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let key = node.public_key();
    let core = state.join(".ryeos/bundles/core");
    let commands = ryeos_node_runtime::bundle_admission::command_items(&core).unwrap();
    assert!(!commands.is_empty(), "core ships command items");
    let record = ryeos_node_runtime::bundle_admission::read_record(&state, "core", &key)
        .expect("a first init writes core's record");
    assert_eq!(record.commands, commands);
    let entries = |state: &Path| {
        ryeos_node_runtime::act_applier::Applier {
            authorized_keys_dir: None,
            app_root: state,
            held: &ryeos_node_runtime::state_lock::StateLock::acquire(
                &ryeos_node_runtime::state_lock::default_lock_path(state),
            )
            .unwrap(),
            node_key: &node,
            retention: None,
            now: 1,
        }
        .entries()
        .unwrap()
        .iter()
        .filter(|entry| {
            entry.envelope.kind == ryeos_node_runtime::bundle_admission::BUNDLE_INSTALL_KIND
        })
        .count()
    };
    let logged = entries(&state);
    assert!(logged >= 1);

    // A rerun that finds every record current writes nothing.
    run_init(&make_opts(&state)).expect("init again");
    assert_eq!(entries(&state), logged);

    // An upgraded node whose records are missing gets them from the init the
    // upgrade runs, for the bundles it already holds.
    fs::remove_file(
        state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
            "core",
        )),
    )
    .unwrap();
    assert!(
        ryeos_node_runtime::bundle_admission::admitted_digests(&state, "core", &key).is_empty()
    );
    run_init(&make_opts(&state)).expect("the upgrade's init");
    let restored = ryeos_node_runtime::bundle_admission::read_record(&state, "core", &key)
        .expect("the upgrade's init writes the record again");
    assert_eq!(restored.commands, commands);
}

fn init_policy_authority(
    state: &Path,
) -> ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority {
    let node =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(state)).unwrap();
    ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority::load_offline(state, &node)
        .unwrap()
}

fn judge_for<'a>(
    state: &'a std::path::Path,
    lock: &'a ryeos_node_runtime::state_lock::StateLock,
    node: &'a lillux::crypto::Ed25519SigningKey,
    holder: &'a str,
) -> Result<super::bundle_judge::Judge<'a>> {
    super::bundle_judge::Judge::new(
        state,
        lock,
        node,
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(state)).unwrap(),
        holder,
        init_policy_authority(state).runtime_policy(),
        Default::default(),
    )
}

#[test]
fn a_bundle_whose_installer_lacks_a_capability_a_command_needs_is_refused_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let key = node.public_key();
    let record = state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
        "core",
    ));
    fs::remove_file(&record).unwrap();
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(&state)).unwrap();
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(&state),
    )
    .unwrap();
    let core = std::collections::BTreeSet::from(["core".to_owned()]);
    // The node's own grant holds the node-own role, which carries no
    // command-registration capability.
    let node_own = judge_for(&state, &lock, &node, identity.fingerprint()).unwrap();
    let source = state.join(".ryeos/bundles/core");
    let judged = format!("{:#}", node_own.judge_source(&source).unwrap_err());
    assert!(
        judged.contains("bundle_command_capability_missing")
            && judged.contains("ryeos.register.command."),
        "{judged}"
    );
    let refused = format!("{:#}", node_own.admit(&core).unwrap_err());
    assert!(
        refused.contains("bundle_command_capability_missing"),
        "{refused}"
    );
    assert!(!record.exists(), "a refused bundle writes no record");
    assert!(
        ryeos_node_runtime::bundle_admission::admitted_digests(&state, "core", &key).is_empty()
    );
    // The first holder's grant covers them, so the same call admits.
    let holder = judge_for(&state, &lock, &node, &report.user_key_fingerprint).unwrap();
    holder
        .judge_source(&source)
        .expect("the first holder may install core");
    holder.admit(&core).expect("the first holder admits core");
    assert!(record.exists());
}

#[test]
fn a_first_holder_that_holds_no_grant_cannot_judge_or_admit_a_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let record = state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
        "core",
    ));
    fs::remove_file(&record).unwrap();
    fs::remove_file(
        state
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{}.toml", report.user_key_fingerprint)),
    )
    .unwrap();
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(&state),
    )
    .unwrap();
    let applier = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: &state,
        held: &lock,
        node_key: &node,
        retention: None,
        now: lillux::time::unix_secs_now(),
    };
    let head_before = applier.head().unwrap();
    let error = judge_for(&state, &lock, &node, &report.user_key_fingerprint)
        .err()
        .expect("no grant, no installer");
    assert!(format!("{error:#}").contains("holds no grant"), "{error:#}");
    assert!(!record.exists(), "no record is written");
    assert_eq!(
        applier.head().unwrap(),
        head_before,
        "the authority log is unchanged"
    );
}

#[test]
fn the_shared_scan_names_the_lost_first_holder_grant_and_counts_no_node_own_grant_as_another_installer()
 {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(&state)).unwrap();
    let policy = init_policy_authority(&state).runtime_policy();
    let names = installed_bundle_names(&state).unwrap();
    let grants = state.join(".ryeos/node/auth/authorized_keys");
    fs::remove_file(grants.join(format!("{}.toml", report.user_key_fingerprint))).unwrap();
    fs::remove_file(
        state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
            "core",
        )),
    )
    .unwrap();
    let scan = ryeos_node_runtime::bundle_admission::scan_installed_bundles(
        &state,
        &identity,
        &node.public_key(),
        &report.user_key_fingerprint,
        &policy,
        &names,
    )
    .unwrap();
    assert!(scan.installer.is_none() && scan.would_admit.is_empty());
    let core = scan.not_admitted.iter().find(|left| left.bundle == "core");
    let core = core.expect("core is reported");
    assert_eq!(
        core.code,
        ryeos_node_runtime::bundle_admission::INSTALLER_GRANT_UNAVAILABLE
    );
    assert!(core.repair.contains("no other identity"), "{core:?}");
}

#[test]
fn a_first_holder_grant_that_states_no_custody_still_admits_core() {
    // A grant written before custody was stated on issuance carries none; the
    // node finds where the operator key is held (on its own volume), so the
    // full role's custody condition is met.
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let report = run_init(&make_opts(&state)).expect("init");
    let node = node_key(&state);
    let keys_dir = ryeos_engine::roots::RuntimeRoot::new(state.clone()).authorized_keys_dir();
    let fingerprint = &report.user_key_fingerprint;
    let identity =
        ryeos_node_runtime::identity::NodeIdentity::from_signing_key(node_key(&state)).unwrap();
    let held = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &keys_dir,
        &identity,
    )
    .unwrap()
    .expect("the first holder's grant");
    let node_principal = ryeos_node_runtime::identity::identity_of_key(
        &TrustStore::load_node_registry(&state).unwrap(),
        identity.fingerprint(),
    )
    .unwrap();
    super::genesis::write_genesis_grant(
        &keys_dir,
        &held.public_key,
        &held.content,
        None,
        &node_principal,
        &node,
        &lillux::time::iso8601_now(),
        None,
    )
    .unwrap();
    let held = ryeos_node_runtime::identity::load_verified_authorized_key(
        fingerprint,
        &keys_dir,
        &identity,
    )
    .unwrap()
    .unwrap();
    assert!(
        held.issued.custody.is_none(),
        "the rewritten grant states no custody"
    );
    let record = state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
        "core",
    ));
    fs::remove_file(&record).unwrap();
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(&state),
    )
    .unwrap();
    judge_for(&state, &lock, &node, fingerprint)
        .unwrap()
        .admit(&std::collections::BTreeSet::from(["core".to_owned()]))
        .unwrap();
    assert!(record.exists());
}

#[test]
fn a_node_started_before_init_sets_core_commands_aside_and_init_recovers_them() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    run_init(&make_opts(&state)).expect("init");
    let load = || {
        let trust = TrustStore::load_node_registry(&state).unwrap();
        let records = ryeos_node_runtime::bundle_bootstrap::BundleBootstrapLoader {
            app_root: &state,
            trust_store: &trust,
        }
        .load_bundle_section()
        .unwrap();
        ryeos_app::node_config::loader::NodeConfigLoader {
            app_root: &state,
            trust_store: &trust,
        }
        .load_full(
            &ryeos_app::node_config::NodeConfigTable::new(),
            &records,
            &init_policy_authority(&state),
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
        )
        .expect("the node still loads")
    };
    let admitted = load();
    assert!(admitted.unadmitted_commands.is_empty());
    let registered = admitted.commands.len();
    assert!(registered > 0);

    fs::remove_file(
        state.join(ryeos_node_runtime::bundle_admission::record_relative_path(
            "core",
        )),
    )
    .unwrap();
    let before_init = load();
    assert!(before_init.commands.len() < registered);
    assert!(
        before_init
            .unadmitted_commands
            .iter()
            .all(|command| command.bundle == "core"
                && command.code() == "bundle_command_not_admitted"),
        "doctor's bundle_commands row lists exactly core's commands"
    );
    assert_eq!(
        before_init.unadmitted_commands.len(),
        registered - before_init.commands.len()
    );

    run_init(&make_opts(&state)).expect("init recovers it");
    let recovered = load();
    assert!(recovered.unadmitted_commands.is_empty());
    assert_eq!(recovered.commands.len(), registered);
}
