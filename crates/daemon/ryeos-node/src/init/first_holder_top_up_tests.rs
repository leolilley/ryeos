//! A first holder's grant is topped up by the holder's own signed statement,
//! only with the digest of the exact list, and nothing else changes.

use super::*;
use ryeos_engine::trust::compute_fingerprint;
use ryeos_node_runtime::authority_log::AuthorityLog;
use ryeos_node_runtime::identity::{
    AuthorizedBy, GrantTerms, NodeIdentity, WildcardPolicy, load_verified_authorized_key_unjudged,
};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};

fn workspace_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

pub(super) fn set_up_options(root: &std::path::Path) -> super::super::InitOptions {
    super::super::InitOptions {
        app_root: root.to_path_buf(),
        bind: None,
        uds_path: None,
        source_dir: workspace_root().join("bundles"),
        trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
        node_profile: Some("standard".to_owned()),
        host_class: Some("local".to_owned()),
        substrate_identity: Some(
            super::super::SubstrateIdentity::new(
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

pub(super) struct SetUp {
    pub(super) _dir: tempfile::TempDir,
    pub(super) root: std::path::PathBuf,
    pub(super) node_key: Ed25519SigningKey,
    pub(super) node: NodeIdentity,
    pub(super) holder_key: Ed25519SigningKey,
    pub(super) holder: String,
}

fn set_up() -> SetUp {
    set_up_naming(Vec::new())
}

/// A node set up with its first holder alone, for a test that rotates its key.
pub(super) fn set_up_named_for_rotation() -> SetUp {
    set_up()
}

/// A node set up with the extra first holders named at genesis.
pub(super) fn set_up_naming(holders: Vec<super::super::genesis::GenesisHolderKey>) -> SetUp {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let opts = set_up_options(&root);
    let report = if holders.is_empty() {
        super::super::run_init(&opts)
    } else {
        super::super::run_init_with_operator_ceremony(
            &opts,
            super::super::InitOperatorCeremony {
                profile: Default::default(),
                entropy_contribution: None,
                supplied_key: None,
                holders,
                node_name: None,
                confirm_first_holder_scope_additions: None,
            },
            |_| Ok(()),
        )
    }
    .expect("init");
    let node_key =
        lillux::crypto::load_signing_key(&root.join(".ryeos/node/identity/private_key.pem"))
            .expect("node key");
    let holder_key = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(root.clone()).operator_signing_key_path(),
    )
    .expect("the holder's key");
    assert_eq!(
        compute_fingerprint(&holder_key.public_key()),
        report.user_key_fingerprint
    );
    let node = NodeIdentity::from_signing_key(node_key.clone()).unwrap();
    SetUp {
        _dir: dir,
        root,
        node_key,
        node,
        holder: report.user_key_fingerprint,
        holder_key,
    }
}

impl SetUp {
    pub(super) fn keys(&self) -> std::path::PathBuf {
        crate::offline_operation::authorized_keys_dir(&self.root)
    }

    pub(super) fn grant(&self, fingerprint: &str) -> VerifiedAuthorizedKeyGrant {
        load_verified_authorized_key_unjudged(fingerprint, &self.keys(), &self.node)
            .unwrap()
            .expect("a grant")
    }

    pub(super) fn file_digest(&self, fingerprint: &str) -> String {
        lillux::cas::sha256_hex(
            &std::fs::read(self.keys().join(format!("{fingerprint}.toml"))).unwrap(),
        )
    }

    /// The holder's grant as a node set up before `scope` existed wrote it:
    /// every capability but that one.
    pub(super) fn without(&self, scope: &str) {
        self.without_for(&self.holder, scope);
    }

    /// The same, for the grant of the key `fingerprint`.
    pub(super) fn without_for(&self, fingerprint: &str, scope: &str) {
        let grant = self.grant(fingerprint);
        let mut content = grant.content.clone();
        content.capabilities.retain(|entry| entry.name != scope);
        let public_key = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            grant.public_key.raw_bytes(),
        );
        ryeos_node_runtime::identity::write_authorized_key_toml(
            &self.keys(),
            fingerprint,
            &public_key,
            &content,
            &grant.created_at,
            &GrantTerms {
                expires_at: grant.expires_at,
                authorized_by: AuthorizedBy::principal_request(fingerprint, None),
                issued: grant.issued.clone(),
            },
            &self.node_key,
            WildcardPolicy::AllowBootstrap,
        )
        .unwrap();
    }

    pub(super) fn lock(&self) -> StateLock {
        StateLock::acquire(&default_lock_path(&self.root)).unwrap()
    }

    fn plan(&self) -> Option<TopUpPlan> {
        plan(
            &self.root,
            &self.node,
            &self.holder,
            lillux::time::unix_secs_now(),
        )
        .unwrap()
    }
}

/// The scope of an operation init itself never judges, so a grant without it
/// still lets init run.
pub(super) fn an_operation_init_never_judges() -> String {
    table::operations()
        .iter()
        .find(|spec| spec.id == "node.credentials.backup")
        .expect("the operation table lists credentials backup")
        .scope()
}

pub(super) fn a_table_scope(local_only: bool) -> String {
    table::operations()
        .iter()
        .find(|spec| spec.local_socket_only == local_only)
        .expect("an operation of this kind")
        .scope()
}

/// A capability of the table that is not the one a completion's signer needs:
/// a holder lacking that one cannot sign the run's completion at all, whatever
/// a top-up would add.
pub(super) fn a_table_scope_the_completion_does_not_need() -> String {
    table::operations()
        .iter()
        .find(|spec| !spec.local_socket_only && spec.id != super::super::COMPLETION_OPERATION)
        .expect("an operation of this kind")
        .scope()
}

pub(super) fn the_completion_scope() -> String {
    table::operations()
        .iter()
        .find(|spec| spec.id == super::super::COMPLETION_OPERATION)
        .expect("the completion's operation is in the table")
        .scope()
}

/// A node from before the log whose holder lacks the scope the run's own
/// completion needs: a bare init ends on the list naming what the confirmed
/// run cures, changes nothing, and the confirmed init adds the scope and boots.
/// A node with a log whose holder lacks a scope has its log hold that grant,
/// which this fixture has no way to write, so only the pre-log node is built.
#[test]
fn a_node_before_the_log_whose_holder_lacks_the_completions_own_scope_is_shown_the_list_then_boots()
{
    let node = set_up();
    node.without(&the_completion_scope());
    before_the_log(&node);
    let before = node.file_digest(&node.holder);
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the list is offered");
    assert!(
        shown
            .additions
            .iter()
            .any(|addition| addition.scope == the_completion_scope())
    );
    let needed = shown.needed_by_run.as_deref().expect("it names the cure");
    assert!(needed.contains(&the_completion_scope()), "{needed}");
    assert_eq!(
        node.file_digest(&node.holder),
        before,
        "a bare init changes nothing"
    );
    rerun(&node, Some(&shown.confirmation));
    super::super::verify_init_completion(&node.root)
        .expect("the node boots")
        .expect("a completion");
}

#[test]
fn only_a_refusal_for_a_scope_the_pending_list_adds_ends_a_run_on_the_list() {
    let list = |applied| ScopeAdditions {
        holder: "holder".into(),
        confirmation: "digest".into(),
        applied,
        needed_by_run: None,
        additions: vec![ShownAddition {
            scope: "ryeos.offline.listed".into(),
            operation: "listed",
            authority_bearing: false,
            local_socket_only: false,
        }],
    };
    let refused = |scope: &str| {
        anyhow::Error::new(crate::apply_authority::CapabilityMissing::for_tests(scope))
    };
    assert_eq!(
        list(false).adds_the_scope_refused(&refused("ryeos.offline.listed")),
        Some("ryeos.offline.listed")
    );
    assert_eq!(
        list(false).adds_the_scope_refused(&refused("ryeos.offline.unlisted")),
        None
    );
    assert_eq!(
        list(true).adds_the_scope_refused(&refused("ryeos.offline.listed")),
        None
    );
    assert_eq!(
        list(false).adds_the_scope_refused(&anyhow::anyhow!("another refusal")),
        None
    );
}

#[test]
fn a_grant_that_holds_every_table_capability_needs_no_top_up() {
    let node = set_up();
    assert_eq!(node.plan(), None);
}

#[test]
fn a_missing_capability_is_added_with_the_confirmed_digest_and_nothing_else_changes() {
    let node = set_up();
    let scope = a_table_scope(false);
    node.without(&scope);
    let before = node.grant(&node.holder);
    let own = node.grant(&compute_fingerprint(&node.node_key.public_key()));
    let own_file = node.file_digest(&own.fingerprint);
    let plan = node.plan().expect("the grant lacks one");
    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.additions[0].scope, scope);
    assert_eq!(plan.additions[0].capability.conditions, []);

    let lock = node.lock();
    let signed = apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap();
    let after = node.grant(&node.holder);
    let mut expected = before.content.capabilities.clone();
    expected.push(plan.additions[0].capability.clone());
    assert_eq!(after.content.capabilities, expected);
    assert_eq!(after.content.roles, before.content.roles);
    assert_eq!(after.content.conditions, before.content.conditions);
    assert_eq!(after.issued, before.issued);
    assert_eq!(
        after.authorized_by,
        AuthorizedBy::principal_request(&node.holder, Some(signed.digest().unwrap()))
    );
    assert_eq!(node.file_digest(&own.fingerprint), own_file);
    let log = AuthorityLog::open(
        &node.root,
        &lock,
        &node.node_key,
        ryeos_node_runtime::authority_log::FirstWindow(None),
        lillux::time::unix_secs_now(),
    )
    .unwrap();
    let entry = log.entries().last().unwrap();
    assert_eq!(
        entry.envelope.kind,
        ryeos_node_runtime::act_applier::TOP_UP_KIND
    );
    assert_eq!(node.plan(), None, "a second top-up has nothing to add");
}

#[test]
fn a_local_only_operations_capability_arrives_with_the_local_socket_condition() {
    let node = set_up();
    let scope = a_table_scope(true);
    node.without(&scope);
    let plan = node.plan().unwrap();
    assert!(plan.additions[0].local_socket_only);
    let lock = node.lock();
    apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap();
    let added = node
        .grant(&node.holder)
        .content
        .capabilities
        .into_iter()
        .find(|entry| entry.name == scope)
        .unwrap();
    assert!(!added.pass_on);
    assert_eq!(
        added.conditions,
        vec![ryeos_node_runtime::condition::Condition::LocalSocket {}]
    );
}

#[test]
fn a_digest_of_another_list_or_another_key_adds_nothing() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let plan = node.plan().unwrap();
    let file = node.file_digest(&node.holder);
    let lock = node.lock();
    let wrong = apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &"0".repeat(64),
    )
    .unwrap_err();
    assert!(format!("{wrong:#}").contains("top_up_confirmation_mismatch"));
    let stranger = lillux::crypto::signing_key_from_seed(&[77; 32]);
    let refused = apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &stranger,
        &plan,
        &plan.confirmation,
    )
    .unwrap_err();
    assert!(format!("{refused:#}").contains("first_holder_key_unavailable"));
    assert_eq!(node.file_digest(&node.holder), file);
}

#[test]
fn a_statement_signed_by_a_key_other_than_the_grants_is_refused() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let plan = node.plan().unwrap();
    let file = node.file_digest(&node.holder);
    let capabilities = plan
        .additions
        .iter()
        .map(|a| a.capability.clone())
        .collect();
    let signed = ryeos_node_runtime::act_applier::TopUpStatement::new(
        &node.holder,
        &plan.replaces,
        capabilities,
    )
    .unwrap()
    .sign(&lillux::crypto::signing_key_from_seed(&[78; 32]))
    .unwrap();
    let lock = node.lock();
    let refused = Applier {
        authorized_keys_dir: None,
        app_root: &node.root,
        held: &lock,
        node_key: &node.node_key,
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
    .extend_first_holder_grant(&node.node, &node.keys(), &signed)
    .unwrap_err();
    assert!(
        refused.to_string().contains("top_up_signature_invalid"),
        "{refused}"
    );
    assert_eq!(node.file_digest(&node.holder), file);
}

#[test]
fn every_operation_of_the_table_is_in_a_first_holders_grant_after_genesis() {
    let node = set_up();
    let grant = node.grant(&node.holder);
    for spec in table::operations() {
        assert!(
            grant
                .content
                .capabilities
                .iter()
                .any(|held| held.name == spec.scope()),
            "{} is not in a first holder's grant: a new command would be left out",
            spec.id
        );
    }
}

#[test]
fn an_ended_grant_is_refused_typed_and_is_not_brought_back() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let plan = node.plan().unwrap();
    ryeos_node_runtime::identity::end_authorized_key_toml(
        &node.keys(),
        &node.holder,
        Some(1),
        &AuthorizedBy::principal_request(&node.holder, None),
        &node.node,
        |_| Ok(()),
    )
    .unwrap();
    let file = node.file_digest(&node.holder);
    let lock = node.lock();
    let refused = run(
        &node.root,
        &lock,
        &node.node_key,
        &node.holder_key,
        Some(&plan.confirmation),
    )
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("top_up_grant_not_live"),
        "{refused:#}"
    );
    assert_eq!(node.file_digest(&node.holder), file);
    assert_eq!(
        run(&node.root, &lock, &node.node_key, &node.holder_key, None)
            .unwrap()
            .map(|a| a.applied),
        None,
        "a bare init over an ended grant shows nothing and writes nothing"
    );
}

#[test]
fn a_bare_run_shows_the_list_and_its_digest_and_writes_nothing() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let file = node.file_digest(&node.holder);
    let lock = node.lock();
    let shown = run(&node.root, &lock, &node.node_key, &node.holder_key, None)
        .unwrap()
        .expect("a list");
    assert!(!shown.applied);
    assert_eq!(shown.additions.len(), 1);
    assert_eq!(
        Some(shown.confirmation),
        node.plan().map(|plan| plan.confirmation)
    );
    assert_eq!(node.file_digest(&node.holder), file);
}

#[test]
fn an_init_over_a_running_node_is_refused_and_adds_nothing() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let file = node.file_digest(&node.holder);
    let running = node.lock();
    let mut opts = set_up_options(&node.root);
    opts.skip_preflight = true;
    let refused = super::super::run_init(&opts).unwrap_err();
    assert!(
        format!("{refused:#}").contains("node_running_trust_change"),
        "{refused:#}"
    );
    drop(running);
    assert_eq!(node.file_digest(&node.holder), file);
}

#[test]
fn a_node_with_no_authority_log_is_topped_up_and_the_log_starts_with_that_entry() {
    let node = set_up();
    node.without(&a_table_scope(false));
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(
        &node.root,
    ))
    .unwrap();
    let plan = node.plan().expect("the grant lacks one");
    let lock = node.lock();
    apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .expect("the top-up starts the log");
    let log = AuthorityLog::open(
        &node.root,
        &lock,
        &node.node_key,
        ryeos_node_runtime::authority_log::FirstWindow(None),
        lillux::time::unix_secs_now(),
    )
    .unwrap();
    assert_eq!(log.entries().len(), 1);
    assert_eq!(
        log.entries()[0].envelope.kind,
        ryeos_node_runtime::act_applier::TOP_UP_KIND
    );
    let window =
        ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy::load_offline(
            &node.root, &node.node,
        )
        .unwrap()
        .retention()
        .envelope_retention_secs;
    assert_eq!(log.head().unwrap().body.envelope_window_secs, window);
}

#[test]
fn a_node_with_no_log_and_no_loadable_policy_is_refused_with_the_cause_and_nothing_is_written() {
    let node = set_up();
    node.without(&a_table_scope(false));
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(
        &node.root,
    ))
    .unwrap();
    let plan = node.plan().expect("the grant lacks one");
    let file = node.file_digest(&node.holder);
    std::fs::remove_dir_all(
        ryeos_node_runtime::node_policy::generation::policy_directory(&node.root),
    )
    .unwrap();
    let lock = node.lock();
    let refused = apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap_err();
    let message = format!("{refused:#}");
    assert!(
        message.contains("authority_log_window_unknown"),
        "{message}"
    );
    assert!(
        message.contains("authority log policy did not load"),
        "{message}"
    );
    assert_eq!(node.file_digest(&node.holder), file);
}

/// A node set up before the authority log: its log is gone, so the grant its
/// completion names is in no log.
fn without_log(node: &SetUp) {
    std::fs::remove_dir_all(ryeos_node_runtime::authority_log::authority_log_dir(
        &node.root,
    ))
    .unwrap();
}

/// A node as it stood before its authority log began: the log is gone and the
/// holder-signed completion on disk is the one such a node wrote, with no mark
/// that a log held an entry, signed again by the holder and sealed by the node.
pub(super) fn before_the_log(node: &SetUp) {
    without_log(node);
    let path = super::super::init_completion_path(&node.root);
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    document["body"]
        .as_object_mut()
        .unwrap()
        .remove("log_started");
    let canonical = lillux::canonical_json(&document["body"]).unwrap();
    let sign = |key: &Ed25519SigningKey| {
        crate::offline_operation::contract::encode_signature(&key.sign(canonical.as_bytes()))
    };
    document["signature"] = serde_json::json!(sign(&node.holder_key));
    document["node_seal"] = serde_json::json!(sign(&node.node_key));
    std::fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
}

pub(super) fn rerun(node: &SetUp, confirm: Option<&str>) -> super::super::InitReport {
    try_rerun(node, confirm).expect("init over the set-up node")
}

fn try_rerun(node: &SetUp, confirm: Option<&str>) -> anyhow::Result<super::super::InitReport> {
    super::super::run_init_with_operator_ceremony(
        &set_up_options(&node.root),
        super::super::InitOperatorCeremony {
            profile: Default::default(),
            entropy_contribution: None,
            supplied_key: None,
            holders: Vec::new(),
            node_name: None,
            confirm_first_holder_scope_additions: confirm.map(str::to_owned),
        },
        |_| Ok(()),
    )
}

/// The offline limits the completion on disk records, read without judging
/// it: a node from before the log refuses to judge its own completion.
fn recorded_limits(node: &SetUp) -> serde_json::Value {
    let bytes = std::fs::read(super::super::init_completion_path(&node.root)).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    document["body"]["offline_limits"].clone()
}

fn boot_refusal(node: &SetUp) -> String {
    format!(
        "{:#}",
        super::super::verify_init_completion(&node.root).unwrap_err()
    )
}

#[test]
fn a_node_before_the_log_whose_grant_lacks_nothing_is_offered_a_recording_and_boots_after_it() {
    let node = set_up();
    before_the_log(&node);
    let limits_before = recorded_limits(&node);
    assert!(limits_before.is_object(), "the set-up node records limits");
    let refused = boot_refusal(&node);
    assert!(
        refused.contains("completion_root_grant_unrecorded"),
        "{refused}"
    );
    // The grant lacks nothing, and the log does not hold it: the list is empty.
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the recording is offered");
    assert!(!shown.applied);
    assert!(shown.additions.is_empty());
    // The root this run wrote names a grant still in no log.
    assert!(boot_refusal(&node).contains("completion_root_grant_unrecorded"));
    let applied = rerun(&node, Some(&shown.confirmation))
        .first_holder_scope_additions
        .expect("the recording is applied");
    assert!(applied.applied && applied.additions.is_empty());
    let log = AuthorityLog::open_read(&node.root, &node.node_key.public_key()).unwrap();
    assert_eq!(log.entries().len(), 1);
    assert_eq!(
        log.entries()[0].envelope.kind,
        ryeos_node_runtime::act_applier::TOP_UP_KIND
    );
    super::super::verify_init_completion(&node.root)
        .expect("the node boots")
        .expect("a completion");
    // The init over a node from before the log carried its recorded limits
    // into the new completion: none was dropped.
    assert_eq!(recorded_limits(&node), limits_before);
    // Once recorded, nothing more is offered.
    assert!(rerun(&node, None).first_holder_scope_additions.is_none());
}

#[test]
fn a_node_before_the_log_whose_grant_lacks_a_capability_boots_after_the_confirmed_init() {
    let node = set_up();
    node.without(&a_table_scope_the_completion_does_not_need());
    before_the_log(&node);
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the list is offered");
    assert_eq!(shown.additions.len(), 1);
    assert!(boot_refusal(&node).contains("completion_root_grant_unrecorded"));
    rerun(&node, Some(&shown.confirmation));
    let log = AuthorityLog::open_read(&node.root, &node.node_key.public_key()).unwrap();
    assert_eq!(log.entries().len(), 1);
    super::super::verify_init_completion(&node.root)
        .expect("the node boots")
        .expect("a completion");
}

#[test]
fn a_recording_of_a_grant_is_one_entry_that_changes_no_capability() {
    let node = set_up();
    before_the_log(&node);
    let before = node.grant(&node.holder).content.capabilities.clone();
    let plan = node.plan().expect("the recording is offered");
    assert!(plan.additions.is_empty());
    assert_eq!(
        plan.confirmation,
        ryeos_node_runtime::act_applier::confirmation_digest(&plan.replaces, &[]).unwrap()
    );
    let lock = node.lock();
    apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap();
    assert_eq!(node.grant(&node.holder).content.capabilities, before);
    assert_ne!(node.file_digest(&node.holder), plan.replaces);
}

#[test]
fn an_init_over_an_initialized_node_tops_the_grant_up_before_it_installs_a_bundle() {
    let node = set_up();
    let scope = an_operation_init_never_judges();
    node.without(&scope);
    let confirmation = node.plan().expect("the grant lacks one").confirmation;
    let opts = set_up_options(&node.root);
    let held_before_the_first_bundle = std::cell::Cell::new(None);
    let stopped = super::super::run_init_with_operator_ceremony(
        &opts,
        super::super::InitOperatorCeremony {
            profile: Default::default(),
            entropy_contribution: None,
            supplied_key: None,
            holders: Vec::new(),
            node_name: None,
            confirm_first_holder_scope_additions: Some(confirmation),
        },
        |progress| {
            if progress.phase == super::super::InitPhase::InstallingBundles {
                held_before_the_first_bundle.set(Some(
                    node.grant(&node.holder)
                        .content
                        .capabilities
                        .iter()
                        .any(|held| held.name == scope),
                ));
                anyhow::bail!("stopped at the first bundle");
            }
            Ok(())
        },
    );
    assert!(stopped.is_err());
    assert_eq!(
        held_before_the_first_bundle.get(),
        Some(true),
        "the grant held the capability when the first bundle was about to be judged"
    );
}

#[test]
fn a_topped_up_grant_is_found_after_the_log_trims_and_the_old_one_is_not() {
    let node = set_up();
    node.without(&a_table_scope(false));
    let old = node.file_digest(&node.holder);
    let plan = node.plan().expect("the grant lacks one");
    let lock = node.lock();
    apply(
        &node.root,
        &lock,
        &node.node_key,
        &node.node,
        &node.holder_key,
        &plan,
        &plan.confirmation,
    )
    .unwrap();
    let new = node.file_digest(&node.holder);
    assert_ne!(old, new);
    // Both windows pass: the top-up's body and envelope age out.
    let retention = ryeos_node_runtime::authority_log::trim::Retention {
        body_retention_secs: 1,
        envelope_retention_secs: 1,
        max_bytes: 1 << 30,
    };
    let later = lillux::time::unix_secs_now() + 10_000;
    let mut log = AuthorityLog::open(
        &node.root,
        &lock,
        &node.node_key,
        ryeos_node_runtime::authority_log::FirstWindow(None),
        later,
    )
    .unwrap();
    let genesis = ryeos_node_runtime::grant_body::test_identity();
    log.trim(&lock, &node.node_key, &genesis, retention, later)
        .unwrap();
    // What a bundle-set update's preparation looks up: the current grant.
    let (seq, hash) = log
        .grant_position(&new)
        .unwrap()
        .expect("the topped-up grant is found through the checkpoint");
    log.position_holds(seq, &hash, &new).unwrap();
    assert_eq!(log.grant_position(&old).unwrap(), None);
}

/// What a bare run must leave exactly as it found it when it refuses at its
/// first read.
fn files_of(node: &SetUp) -> Vec<Vec<u8>> {
    vec![
        std::fs::read(super::super::init_completion_path(&node.root)).unwrap(),
        std::fs::read(node.keys().join(format!("{}.toml", node.holder))).unwrap(),
    ]
}

#[test]
fn a_node_with_a_log_refuses_a_grant_the_log_does_not_hold_at_its_first_read() {
    let node = set_up();
    // The grant file is put back as an older one while the log holds an entry:
    // no waiver applies, whatever the completion says.
    node.without(&a_table_scope(false));
    let before = files_of(&node);
    let refused = try_rerun(&node, None).expect_err("a bare init over it is refused");
    assert!(
        format!("{refused:#}").contains("completion_root_grant_unrecorded"),
        "{refused:#}"
    );
    assert_eq!(files_of(&node), before, "nothing changed");
}

#[test]
fn a_node_born_with_a_log_that_lost_its_log_is_refused_at_its_first_read() {
    let node = set_up();
    // The completion records that a log held an entry; the folder is gone.
    without_log(&node);
    let before = files_of(&node);
    let refused = try_rerun(&node, None).expect_err("a bare init over it is refused");
    assert!(
        format!("{refused:#}").contains("authority_log_missing"),
        "{refused:#}"
    );
    assert_eq!(files_of(&node), before, "nothing changed");
}

#[test]
fn a_bare_init_over_a_node_with_no_log_shows_the_list_and_changes_nothing_then_a_confirmed_one_succeeds()
 {
    let node = set_up();
    node.without(&an_operation_init_never_judges());
    let log = ryeos_node_runtime::authority_log::authority_log_dir(&node.root);
    before_the_log(&node);
    let completion = super::super::init_completion_path(&node.root);
    let before = std::fs::read(&completion).unwrap();
    let grant = node.file_digest(&node.holder);
    let opts = set_up_options(&node.root);
    let shown = super::super::run_init(&opts)
        .expect("a bare run shows the list")
        .first_holder_scope_additions
        .expect("the list");
    assert!(!shown.applied);
    assert_eq!(std::fs::read(&completion).unwrap(), before);
    assert_eq!(node.file_digest(&node.holder), grant);
    assert!(!log.exists(), "a bare run starts no log");
    let report = super::super::run_init_with_operator_ceremony(
        &opts,
        super::super::InitOperatorCeremony {
            profile: Default::default(),
            entropy_contribution: None,
            supplied_key: None,
            holders: Vec::new(),
            node_name: None,
            confirm_first_holder_scope_additions: Some(shown.confirmation),
        },
        |_| Ok(()),
    )
    .expect("the confirmed run succeeds");
    assert!(
        report
            .first_holder_scope_additions
            .is_some_and(|added| added.applied)
    );
    assert!(log.exists(), "the top-up gave the log its first entry");
}

#[test]
fn an_init_over_a_node_that_lost_its_log_is_refused_with_the_cure() {
    let node = set_up();
    // The completion records that a log held an entry; the folder is gone.
    without_log(&node);
    let refused = format!(
        "{:#}",
        super::super::run_init(&set_up_options(&node.root)).unwrap_err()
    );
    assert!(refused.contains("authority_log_missing"), "{refused}");
    assert!(
        refused.contains("restore the log from a backup"),
        "{refused}"
    );
}

#[test]
fn a_node_before_the_log_whose_holder_lacks_nothing_is_shown_the_empty_list_then_recorded_and_starts()
 {
    let node = set_up();
    before_the_log(&node);
    let completion = super::super::init_completion_path(&node.root);
    let before = std::fs::read(&completion).unwrap();
    let shown = rerun(&node, None)
        .first_holder_scope_additions
        .expect("the empty list is shown");
    assert!(!shown.applied && shown.additions.is_empty());
    assert_eq!(
        std::fs::read(&completion).unwrap(),
        before,
        "a bare run changes nothing"
    );
    let applied = rerun(&node, Some(&shown.confirmation))
        .first_holder_scope_additions
        .expect("the recording is applied");
    assert!(applied.applied && applied.additions.is_empty());
    let log = AuthorityLog::open_read(&node.root, &node.node_key.public_key()).unwrap();
    assert_eq!(log.entries().len(), 1);
    super::super::verify_init_completion(&node.root)
        .expect("the node starts")
        .expect("a completion");
}
