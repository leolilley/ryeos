//! Shared test state builder for handler tests.
//!
//! Every builder returns the Store owner ahead of the application, so
//! `let (dir, _store_owner, state) = ...` drops the application, and every
//! Store `Arc` it holds, before the owner closes the Store and before the
//! directory is removed. Tasks that hold the application must finish before
//! the owner drops. The owner stays on the thread that built it.
//!
//! Provides two modes:
//! - `build_test_state()`: empty engine (fast, for error-path tests)
//! - `build_test_state_with_bundles()`: full engine with workspace
//!   bundles (slower, for happy-path tests; requires populated bundles)

pub mod dedicated_session_fixtures;
pub mod gated;
pub mod product_witness_fixtures;

pub use gated::gated;

use std::sync::Arc;

use ryeos_app::state::AppState;
use ryeos_app::test_support::TestStateStore;
use ryeos_engine::kind_registry::KindRegistry;

/// Build a minimal AppState with an empty engine.
/// Suitable for error paths that complete before item resolution, such as a
/// malformed ref, a kind mismatch, or an explicitly unknown kind. Tests that
/// need to distinguish a known-but-missing item use
/// [`build_test_state_with_bundles`].
pub fn build_test_state() -> (tempfile::TempDir, TestStateStore, AppState) {
    let engine = empty_engine();
    build_test_state_with_engine(engine)
}

fn empty_engine() -> Arc<ryeos_engine::engine::Engine> {
    Arc::new(
        ryeos_engine::engine::Engine::new(
            KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        )
        // No signers, and a node registry with no recorded succession: every key
        // owns its own solo principal.
        .with_trust_store(ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[])),
    )
}

/// Reopen the complete state-store projection over an existing test root.
/// This deliberately reconstructs the service owners instead of reusing any
/// process-local AppState maps, matching the daemon-restart observation gate.
pub fn reopen_test_state(tmpdir: &tempfile::TempDir) -> (TestStateStore, AppState) {
    build_test_state_at(tmpdir.path(), empty_engine(), false)
}

/// Build an AppState backed by the live workspace bundles.
/// Suitable for resolution paths that must distinguish a missing item from an
/// unknown kind using the real kind, parser, and composer registries.
///
/// The node's own space (the state's app root) is the engine's node-config
/// root, so an item planted under it (a role, for one) is found.
pub fn build_test_state_with_bundles() -> (tempfile::TempDir, TestStateStore, AppState) {
    let tmpdir = tempfile::TempDir::new().unwrap();
    // The node's key is made first so the engine trusts the roles it signs
    // in the node's own space.
    let key_path = tmpdir.path().join("identity").join("node-key.pem");
    let identity = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
    let mut engine = build_live_bundle_engine().with_node_config_root(tmpdir.path().to_path_buf());
    engine.trust_store = engine
        .trust_store
        .with_added_signer(
            identity.verifying_key(),
            "test-support: node",
            ryeos_engine::trust::SignerScope {
                spaces: vec![ryeos_engine::trust::SignerSpace::Node],
                kinds: vec!["*".to_string()],
                projects: Vec::new(),
            },
        )
        .unwrap();
    identity
        .write_public_identity(&ryeos_engine::trust::node_public_identity_path(
            tmpdir.path(),
        ))
        .unwrap();
    ryeos_node_runtime::operator_identity::test_support::install_operator(tmpdir.path(), &identity);
    let (store_owner, state) = build_test_state_at(tmpdir.path(), Arc::new(engine), false);
    (tmpdir, store_owner, state)
}

pub fn build_test_state_with_engine(
    engine: Arc<ryeos_engine::engine::Engine>,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let tmpdir = tempfile::TempDir::new().unwrap();
    let (store_owner, state) = build_test_state_at(tmpdir.path(), engine, true);
    (tmpdir, store_owner, state)
}

fn build_test_state_at(
    root: &std::path::Path,
    engine: Arc<ryeos_engine::engine::Engine>,
    create_identity: bool,
) -> (TestStateStore, AppState) {
    let runtime_db_path = TestStateStore::runtime_state_dir(root).join("runtime.sqlite3");
    let key_path = root.join("identity").join("node-key.pem");
    let config = ryeos_node_runtime::config::Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        db_path: runtime_db_path.clone(),
        uds_path: root.join("test.sock"),
        app_root: root.to_path_buf(),
        node_signing_key_path: key_path.clone(),
        authorized_keys_dir: root.join("auth"),
    };
    let identity = if create_identity {
        ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap()
    } else {
        ryeos_node_runtime::identity::NodeIdentity::load(&key_path).unwrap()
    };
    // The node's own roles are read against its authority log, as the
    // daemon's engine reads them.
    let engine = Arc::new(engine.as_ref().clone().with_node_role_record(Arc::new(
        ryeos_node_runtime::authority_log::node_roles::LoggedNodeRoles::new(
            root,
            identity.verifying_key().clone(),
        ),
    )));
    // Admission classifies the configured operator separately from remote
    // node claimants. Keep that authority real in the shared fixture so tests
    // exercise the production identity check instead of failing before the
    // claim contract is reached.
    // Node-signed records (remote pins, registry records) verify against the
    // node public identity document.
    if create_identity {
        identity
            .write_public_identity(&ryeos_engine::trust::node_public_identity_path(root))
            .unwrap();
        ryeos_node_runtime::operator_identity::test_support::install_operator(root, &identity);
    }
    let signer = Arc::new(ryeos_app::state_store::NodeIdentitySigner::from_identity(
        &identity,
    ));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_string(),
        identity.verifying_key().clone(),
    );
    let write_barrier = ryeos_app::write_barrier::WriteBarrier::new();
    let store_owner = ryeos_app::test_support::TestStateStore::open_with_barrier(
        root,
        signer,
        write_barrier.clone(),
        Arc::new(head_trust),
    )
    .unwrap();
    let state_store = std::sync::Arc::clone(store_owner.store());
    let kind_profiles = Arc::new(ryeos_app::kind_profiles::KindProfileRegistry::build(None));
    let events = Arc::new(ryeos_app::event_store_service::EventStoreService::new(
        state_store.clone(),
    ));
    events.set_shared_replay_budget(6_291_456).unwrap();
    let event_streams = Arc::new(ryeos_app::event_stream::ThreadEventHub::new(16));
    let threads = Arc::new(
        ryeos_app::thread_lifecycle::ThreadLifecycleService::new_for_test_with_site_id(
            state_store.clone(),
            engine.clone(),
            kind_profiles.clone(),
            events.clone(),
            event_streams.clone(),
            "site:testhost",
        )
        .expect("valid test site identity"),
    );
    let commands = Arc::new(ryeos_app::command_service::CommandService::new(
        state_store.clone(),
        kind_profiles,
        events.clone(),
    ));

    let controller_lifetime = store_owner.controller_lifetime();
    let state = build_app_state(
        config,
        identity,
        state_store,
        engine,
        threads,
        events,
        commands,
        write_barrier,
        event_streams,
        controller_lifetime,
    );
    (store_owner, state)
}

fn build_live_bundle_engine() -> ryeos_engine::engine::Engine {
    // A node registry with no recorded succession, so every key owns its own
    // solo principal, as on a node that has not rotated.
    let trust_store = ryeos_engine::test_support::live_trust_store();
    let trust_store = if trust_store.succession().is_none() {
        trust_store.with_succession_chain(&[])
    } else {
        trust_store
    };
    let core_bundle = ryeos_engine::test_support::core_bundle_root();
    let workflow_bundles = ryeos_engine::test_support::workflow_bundle_roots();
    let ryeos_ui_bundle = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui");

    let mut kind_roots = vec![core_bundle.join(".ryeos/node/engine/kinds")];
    kind_roots.extend(
        workflow_bundles
            .iter()
            .map(|root| root.join(".ryeos/node/engine/kinds")),
    );
    kind_roots.push(ryeos_ui_bundle.join(".ryeos/node/engine/kinds"));
    let kinds =
        KindRegistry::load_base(&kind_roots, &trust_store).expect("load live kind registry");

    let mut bundle_roots = vec![core_bundle];
    bundle_roots.extend(workflow_bundles);
    bundle_roots.push(ryeos_ui_bundle);
    let (parser_tools, _) =
        ryeos_engine::parsers::ParserRegistry::load_base(&bundle_roots, &trust_store, &kinds)
            .expect("load live parser tools");
    let native_handlers = ryeos_engine::test_support::load_live_handler_registry();
    let parser_dispatcher =
        ryeos_engine::parsers::ParserDispatcher::new(parser_tools, Arc::clone(&native_handlers));
    let composers = ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &native_handlers)
        .expect("derive live composers");

    ryeos_engine::engine::Engine::new(kinds, parser_dispatcher, bundle_roots)
        .with_trust_store(trust_store.clone())
        .with_node_trust_store(trust_store)
        .with_composers(composers)
}

pub fn build_test_state_with_hosted_policy(
    token_ttl_secs: u64,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    build_test_state_with_hosted_policy_choices(true, token_ttl_secs)
}

pub fn build_test_state_with_disabled_hosted_admission()
-> (tempfile::TempDir, TestStateStore, AppState) {
    build_test_state_with_hosted_policy_choices(false, 600)
}

/// [`build_test_state_with_hosted_policy`] backed by the live workspace
/// bundles, so the shipped roles read live.
pub fn build_test_state_with_bundles_and_hosted_policy(
    token_ttl_secs: u64,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let (tmpdir, store_owner, mut state) = build_test_state_with_bundles();
    set_hosted_policy(&mut state, true, token_ttl_secs);
    (tmpdir, store_owner, state)
}

fn build_test_state_with_hosted_policy_choices(
    admission_enabled: bool,
    token_ttl_secs: u64,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let (tmpdir, store_owner, mut state) = build_test_state();
    set_hosted_policy(&mut state, admission_enabled, token_ttl_secs);
    (tmpdir, store_owner, state)
}

fn set_hosted_policy(state: &mut AppState, admission_enabled: bool, token_ttl_secs: u64) {
    state.node_policy = Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            ryeos_node_runtime::node_policy::default_launch_trust_record(),
            ryeos_node_runtime::node_policy::shipped_client_address_record(),
            // A node that admits keys by token names the token ceiling, as
            // each shipped profile that admits by token does.
            ryeos_node_runtime::node_policy::caller_roles_record_with_token_ceiling("full"),
            ryeos_node_runtime::node_policy::default_authorization_record(),
            ryeos_node_runtime::node_policy::shipped_event_storage_record(),
            ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
            ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
            ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
            ryeos_node_runtime::node_policy::shipped_bundle_staging_record(),
            ryeos_node_runtime::node_policy::shipped_publication_lane_record(),
            Arc::new(ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy()),
            Arc::new(test_object_closure_policy()),
            Arc::new(
                ryeos_node_runtime::node_policy::sections::hosted::HostedNodePolicy {
                    schema: 1,
                    admission_enabled,
                    admission_token_ttl_secs: admission_enabled.then_some(token_ttl_secs),
                    allow_loopback_http: true,
                },
            ),
        ])
        .with_test_source::<ryeos_node_runtime::node_policy::sections::hosted::HostedNodePolicy>(
            std::path::PathBuf::from("node/policy/hosted.yaml"),
        ),
    );
}

// Test fixture: one argument per AppState component under test.
fn build_app_state(
    config: ryeos_node_runtime::config::Config,
    identity: ryeos_node_runtime::identity::NodeIdentity,
    state_store: Arc<ryeos_app::state_store::StateStore>,
    engine: Arc<ryeos_engine::engine::Engine>,
    threads: Arc<ryeos_app::thread_lifecycle::ThreadLifecycleService>,
    events: Arc<ryeos_app::event_store_service::EventStoreService>,
    commands: Arc<ryeos_app::command_service::CommandService>,
    write_barrier: ryeos_app::write_barrier::WriteBarrier,
    event_streams: Arc<ryeos_app::event_stream::ThreadEventHub>,
    controller_lifetime: Arc<ryeos_node_runtime::state_lock::StateLockLease>,
) -> AppState {
    let snapshot = ryeos_app::node_config::NodeConfigSnapshot {
        stale_bindings: Vec::new(),
        unadmitted_commands: Vec::new(),
        external_execution: Vec::new(),
        guest_runtime_materialization: Vec::new(),
        runtime_snapshot_production: Vec::new(),
        runtime_snapshot_qualification: Vec::new(),
        bundles: vec![],
        routes: vec![],
        commands: vec![],
    };
    let test_command_registry =
        Arc::new(ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap());
    let test_auth = Arc::new(ryeos_runtime::authorizer::Authorizer::new());

    AppState {
        config: Arc::new(config),
        daemon_build: ryeos_app::build_info::get(),
        isolation: Arc::new(ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring()),
        state_store,
        engine,
        resolution_cache: std::sync::Arc::new(ryeos_app::resolution_cache::ResolutionCache::new(
            128,
        )),
        engine_cache: ryeos_app::engine_cache::EngineCache::new(
            ryeos_app::engine_cache::EngineCacheConfig::default(),
        ),
        identity: Arc::new(identity),
        threads,
        live_input: Arc::new(ryeos_app::live_input_queue::LiveInputQueue::new()),
        events,
        event_streams,
        commands,
        callback_tokens: Arc::new(ryeos_app::callback_token::CallbackCapabilityStore::new()),
        thread_auth: Arc::new(ryeos_app::callback_token::ThreadAuthStore::new()),
        controller_lifetime,
        extensions: {
            let extensions = ryeos_app::extension_state::ExtensionState::new();
            extensions.insert(Arc::new(crate::owner_resolvers::registry()));
            extensions.insert(Arc::new(crate::value_resolvers::registry()));
            Arc::new(extensions)
        },
        write_barrier: Arc::new(write_barrier),
        state_tasks: Default::default(),
        started_at: std::time::Instant::now(),
        started_at_iso: String::new(),
        catalog_health: ryeos_app::state::CatalogHealth {
            status: "ok".into(),
            missing_services: vec![],
        },
        services: Arc::new(crate::registry::build_service_registry()),
        service_descriptors: crate::handlers::ALL,
        node_config: Arc::new(snapshot),
        external_placement_backends: Arc::new(Default::default()),
        external_candidate_connectors: Arc::new(Default::default()),
        external_provider_configurations: Arc::new(Default::default()),
        external_candidate_imports: Arc::new(Default::default()),
        node_policy: Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                ryeos_node_runtime::node_policy::default_launch_trust_record(),
                ryeos_node_runtime::node_policy::shipped_client_address_record(),
                ryeos_node_runtime::node_policy::shipped_caller_roles_record(),
                ryeos_node_runtime::node_policy::default_authorization_record(),
                ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
                ryeos_node_runtime::node_policy::shipped_bundle_staging_record(),
                ryeos_node_runtime::node_policy::shipped_publication_lane_record(),
                Arc::new(
                    ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
                ),
                Arc::new(test_object_closure_policy()),
            ]),
        ),
        vault: Arc::new(ryeos_app::vault::EmptyVault),
        provider_env: std::sync::Arc::new(ryeos_app::vault::ProviderEnvironment::none()),
        route_handlers: Default::default(),
        vault_ceilings: std::sync::Arc::new(ryeos_app::vault::VaultCeilings::operator_only(
            "fp:test-operator",
        )),
        command_registry: test_command_registry,
        authorizer: test_auth,
        ignore_matcher: Arc::new(
            ryeos_app::ignore::IgnoreMatcher::from_config(&ryeos_app::ignore::IgnoreConfig {
                patterns: Vec::new(),
            })
            .unwrap(),
        ),
        sync_include: std::sync::Arc::new(ryeos_state::project_sync::SyncInclude::for_tests()),
        vault_fingerprint: None,
        accounting: None,
        persistent_sessions: Arc::new(ryeos_app::persistent_session::PersistentSessionPool::new()),
        execution_resources: Arc::new(
            ryeos_app::execution_resources::ExecutionResourcePool::deny_all(),
        ),
        scoped_producer_authorities: Arc::new(Default::default()),
        scoped_producer_processes: Arc::new(Default::default()),
        qualification_workspace_custody: Arc::new(Default::default()),
    }
}

fn test_object_closure_policy()
-> ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy {
    ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy {
        schema: 2,
        max_roots: 256,
        max_objects: 32_768,
        max_blobs: 32_768,
        max_object_bytes: 32 * 1024 * 1024,
        max_total_object_bytes: 64 * 1024 * 1024,
        max_blob_bytes: 128 * 1024 * 1024,
        max_total_blob_bytes: 128 * 1024 * 1024,
        max_response_bytes: 256 * 1024 * 1024,
        max_links_per_object: 100_000,
        restore_history_walk_limit: 10_000,
        local_verification: None,
    }
}

/// A key admitted the way an admission-token claim admits one: a grant of
/// `scopes` at scope any whose issuance names an admission token. Returns
/// the key's principal id (`fp:` form).
pub fn admit_key(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    scopes: &[&str],
) -> String {
    use base64::Engine as _;
    let vk = key.public_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let hash = lillux::cas::sha256_hex(format!("test-admission-{fp}").as_bytes());
    // Written as the fixture of a claimed token, wildcard names included: a
    // test admits a key holding a family of capabilities by one name.
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "admitted-test",
            &scopes
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect::<Vec<_>>(),
        ),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::for_tests(&format!(
                "admission:{}",
                &hash[..12]
            )),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .expect("admitted grant");
    if fp.starts_with("fp:") {
        fp
    } else {
        format!("fp:{fp}")
    }
}

/// Pin a principal record whose root, the node's operator key, adds `key`,
/// and install it on the node's trust store beside any records already
/// pinned. Returns the added key's principal id (`fp:` form). The key resolves
/// to the operator's owner but holds no operator standing of its own.
pub fn add_key_to_operator_record(
    state: &mut AppState,
    key: &lillux::crypto::Ed25519SigningKey,
) -> String {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("load operator");
    let engine = Arc::make_mut(&mut state.engine);
    if engine.trust_store.succession().is_none() {
        engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    }
    engine.trust_store = engine.trust_store.clone().with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(operator.signing_key(), &[key]),
    );
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

/// Add `key` to the node's signer registry as an `Operator`-role signer with
/// `status`. Returns the key's principal id (`fp:` form).
pub fn add_operator_role_signer(
    state: &mut AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    status: ryeos_engine::trust::SignerStatus,
) -> String {
    let mut record = ryeos_engine::trust::SignerRecord::new(
        &key.public_key(),
        "operator-test-signer",
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope {
            spaces: vec![ryeos_engine::trust::SignerSpace::Bundle],
            kinds: vec!["*".to_owned()],
            projects: Vec::new(),
        },
        status,
    );
    record.event = "e".repeat(64);
    let mut records: Vec<_> = state.engine.trust_store.records().cloned().collect();
    records.push(record);
    let store = ryeos_engine::trust::TrustStore::from_registry(
        state.identity.verifying_key().clone(),
        records,
    )
    .expect("trust store")
    .with_succession_chain(&[]);
    Arc::make_mut(&mut state.engine).trust_store = store;
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&key.public_key())
    )
}

/// The `ryeos-request-v1` headers a caller holding `key` sends with one
/// request to the node whose principal id is `audience`, signed now with a
/// fresh nonce, exactly as a client signs them.
pub fn signed_request_headers(
    key: &lillux::crypto::Ed25519SigningKey,
    audience: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Vec<(String, String)> {
    use base64::Engine as _;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs()
        .to_string();
    let nonce = format!("{:032x}", rand::random::<u128>());
    let content_hash = crate::auth::request_content_hash(
        method,
        &ryeos_request_signing::canonical_path_and_query(path_and_query),
        &lillux::cas::sha256_hex(body),
        &timestamp,
        &nonce,
        audience,
    );
    let signature = key.sign(content_hash.as_bytes());
    vec![
        (
            "x-ryeos-key-id".to_owned(),
            format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&key.public_key())
            ),
        ),
        ("x-ryeos-timestamp".to_owned(), timestamp),
        ("x-ryeos-nonce".to_owned(), nonce),
        (
            "x-ryeos-signature".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
        ),
    ]
}

/// The source-node forwarding proof a remote node of `site_id` adds when it
/// forwards a request its principal signed: `primary` is that principal's
/// `ryeos-request-v1` headers (from [`signed_request_headers`]) for the same
/// request, and `forwarder` is the remote node's key.
pub fn forwarding_proof_headers(
    primary: &[(String, String)],
    forwarder: &lillux::crypto::Ed25519SigningKey,
    site_id: &str,
    audience: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Vec<(String, String)> {
    use base64::Engine as _;
    let header = |name: &str| {
        primary
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("the primary headers carry {name}"))
    };
    let forwarding_key_id = format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&forwarder.public_key())
    );
    let content_hash = crate::auth::forwarding_request_content_hash(
        method,
        &ryeos_request_signing::canonical_path_and_query(path_and_query),
        &lillux::cas::sha256_hex(body),
        header("x-ryeos-timestamp"),
        header("x-ryeos-nonce"),
        audience,
        header("x-ryeos-key-id"),
        header("x-ryeos-signature"),
        &forwarding_key_id,
        site_id,
    );
    let signature = forwarder.sign(content_hash.as_bytes());
    vec![
        ("x-ryeos-forwarding-key-id".to_owned(), forwarding_key_id),
        ("x-ryeos-forwarding-site-id".to_owned(), site_id.to_owned()),
        (
            "x-ryeos-forwarding-signature".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()),
        ),
    ]
}

/// The role the fixture operator's grant names: every capability, and the
/// longest grant its holder may issue.
pub const OPERATOR_FIXTURE_ROLE: &str = "fixture-operator";

/// The longest grant, in seconds, the fixture operator's role lets it issue.
pub const OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS: u64 = 31_536_000;

fn plant_operator_fixture_role(state: &AppState) {
    let body = format!(
        "capabilities:\n  - name: \"*\"\n    scope: any\n    pass_on: true\nlimits:\n  {}: {}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
        OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS,
    );
    plant_node_role(
        state,
        OPERATOR_FIXTURE_ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

/// The role that gives only the three issuing services and the longest grant
/// they may issue: for a key that issues grants without holding everything.
pub const ISSUER_FIXTURE_ROLE: &str = "fixture-issuer";

/// Plant [`ISSUER_FIXTURE_ROLE`]. The state must read roles.
pub fn plant_issuer_fixture_role(state: &AppState) {
    start_authority_log(state);
    let entries: String = ["authorize-key", "authorize-client", "renew-key"]
        .iter()
        .map(|service| {
            format!(
                "\n  - name: ryeos.execute.service.identity/{service}\n    scope: any\n    pass_on: false"
            )
        })
        .collect();
    let body = format!(
        "capabilities:{entries}\nlimits:\n  {}: {}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
        OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS,
    );
    plant_node_role(
        state,
        ISSUER_FIXTURE_ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

/// Give the node's operator its own grant, every capability at scope any,
/// and return the issuance of a grant the operator passes on: a grant passed
/// on stands only while its issuer holds what it gives.
pub fn operator_passes_on(state: &AppState) -> ryeos_node_runtime::identity::Issuance {
    operator_grant(state, false)
}

/// [`operator_passes_on`] with the operator's grant naming the role
/// [`OPERATOR_FIXTURE_ROLE`], which holds every capability and the longest
/// grant it may issue: for a test that issues a grant. The state must read
/// roles (a live-bundle state).
pub fn operator_issues_under_role(state: &AppState) -> ryeos_node_runtime::identity::Issuance {
    start_authority_log(state);
    plant_operator_fixture_role(state);
    operator_grant(state, true)
}

fn operator_grant(state: &AppState, under_role: bool) -> ryeos_node_runtime::identity::Issuance {
    use base64::Engine as _;
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("the fixture's operator key");
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .expect("the operator's identity")
        .principal;
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &{
            let mut content = ryeos_node_runtime::identity::GrantContent::direct_any(
                identity.clone(),
                "operator",
                &["*".to_owned()],
            );
            if under_role {
                content.roles = vec![OPERATOR_FIXTURE_ROLE.to_owned()];
                content.capabilities.clear();
            }
            content
        },
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(identity.clone(), "genesis"),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .expect("the operator's grant");
    ryeos_node_runtime::identity::Issuance::passed_on(identity, operator.fingerprint())
}

/// Call the shipped handler of `endpoint` as the gate would have: the real
/// check judges the context's grant against the capabilities its service item
/// requires and the handler receives the proof that check made. See
/// [`ryeos_app::state::test_support::call_service`].
pub fn call_endpoint(
    endpoint: &str,
    params: serde_json::Value,
    ctx: ryeos_app::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<serde_json::Value>> + Send>>
{
    let descriptor = crate::handlers::ALL
        .iter()
        .find(|descriptor| descriptor.endpoint == endpoint)
        .unwrap_or_else(|| panic!("no shipped service serves {endpoint}"));
    ryeos_app::state::test_support::call_service(descriptor, params, ctx, state)
}

/// The context the signed invokers give a verified local key's request: the
/// route principal carries the digest of the request it verified, and its
/// mechanical conversion marks the call as the person's own fresh act. Tests
/// that call an act whose item requires a fresh act take their context from
/// here, so the fact comes from the same code a real entry runs, never from
/// a setter. `request` stands in for the signed request's bytes.
pub fn signed_request_context(
    principal_id: String,
    scopes: Vec<String>,
    class: ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass,
    request: &[u8],
) -> ryeos_app::handler_context::HandlerContext {
    let mut principal =
        crate::routes::invocation::RoutePrincipal::anonymous(principal_id, "ryeos_signed");
    principal.scopes = scopes;
    principal.verified = true;
    principal.authorized_key_class = Some(class);
    principal.metadata.insert(
        crate::routes::invocation::SIGNED_REQUEST_DIGEST_METADATA_KEY.to_owned(),
        lillux::sha256_hex(request),
    );
    principal.handler_context()
}

/// Write `key` a grant of `scopes` held by the identity the node's trust
/// store resolves the key to, so what the key holds is judged live as that
/// identity's (as `gated` calls are).
pub fn grant_key(state: &AppState, key: &lillux::crypto::Ed25519SigningKey, scopes: &[&str]) {
    write_key_grant(state, key, scopes, false);
}

/// [`grant_key`] with the grant also naming [`ISSUER_FIXTURE_ROLE`], so the
/// key may issue a grant up to that role's limit. The state must read roles.
pub fn grant_key_under_issuing_role(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    scopes: &[&str],
) {
    plant_issuer_fixture_role(state);
    write_key_grant(state, key, scopes, true);
}

fn write_key_grant(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    scopes: &[&str],
    under_role: bool,
) {
    use base64::Engine as _;
    let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint)
        .expect("the key's identity")
        .principal;
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &{
            let mut content = ryeos_node_runtime::identity::GrantContent::direct_any(
                identity.clone(),
                "granted-test",
                &scopes
                    .iter()
                    .map(|scope| (*scope).to_owned())
                    .collect::<Vec<_>>(),
            );
            if under_role {
                content.roles = vec![ISSUER_FIXTURE_ROLE.to_owned()];
            }
            content
        },
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(identity, "test-fixture"),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
    )
    .expect("the key's grant");
}

/// Start the fixture node's authority log, as a node's genesis starts it:
/// a live act appends under the window its first head states.
/// The kinds of the node's authority log entries, oldest first.
pub fn authority_log_kinds(state: &AppState) -> Vec<String> {
    ryeos_node_runtime::act_applier::Applier {
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: None,
        now: lillux::time::unix_secs_now(),
    }
    .entries()
    .expect("read the authority log")
    .into_iter()
    .map(|entry| entry.envelope.kind)
    .collect()
}

pub fn start_authority_log(state: &AppState) {
    const RETENTION: ryeos_node_runtime::authority_log::trim::Retention =
        ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 86_400,
            envelope_retention_secs: 86_400,
            max_bytes: 1 << 30,
        };
    let applier = ryeos_node_runtime::act_applier::Applier {
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: Some(&RETENTION),
        now: lillux::time::unix_secs_now(),
    };
    if applier.head().expect("read the log head").is_none() {
        applier
            .apply(
                ryeos_node_runtime::act_applier::Admission::Gated,
                ryeos_node_runtime::act_applier::Act {
                    kind: "test_fixture".to_owned(),
                    actor: ryeos_node_runtime::grant_body::test_identity(),
                    subject: None,
                    act: serde_json::json!({}),
                    writes: Vec::new(),
                },
            )
            .expect("start the authority log");
    }
}

/// Put the node-space role file `name` with `text` as a logged act, so the
/// log's head records it and the node reads it.
pub fn plant_node_role(state: &AppState, name: &str, text: &str) {
    const RETENTION: ryeos_node_runtime::authority_log::trim::Retention =
        ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 86_400,
            envelope_retention_secs: 86_400,
            max_bytes: 1 << 30,
        };
    let target =
        std::path::PathBuf::from(ryeos_node_runtime::authority_log::node_roles::NODE_ROLES_DIR)
            .join(format!("{name}.yaml"));
    let current = std::fs::read(state.config.app_root.join(&target))
        .ok()
        .map(|bytes| lillux::cas::sha256_hex(&bytes));
    ryeos_node_runtime::act_applier::Applier {
        app_root: &state.config.app_root,
        held: state.controller_lifetime.as_ref(),
        node_key: state.identity.signing_key(),
        retention: Some(&RETENTION),
        now: lillux::time::unix_secs_now(),
    }
    .apply(
        ryeos_node_runtime::act_applier::Admission::Gated,
        ryeos_node_runtime::act_applier::Act {
            kind: "role_change".to_owned(),
            actor: ryeos_node_runtime::grant_body::test_identity(),
            subject: None,
            act: serde_json::json!({ "role": name }),
            writes: vec![ryeos_node_runtime::act_applier::FileWrite::put(
                target,
                text.as_bytes().to_vec(),
                current,
            )],
        },
    )
    .expect("put the role file as a logged act");
}

/// Whether the service gate admits a call needing `capability` from `key`
/// at an object `owner` owns (`resource` when it names one): `key` signs one
/// request, admission verifies it and builds the grant it presents (a passed-on
/// grant judged live against its issuers), and the gate's own decision judges
/// that grant at the target. A request admission refuses panics.
pub fn gate_admits(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    capability: &str,
    owner: &ryeos_state::principal_id::PrincipalId,
    resource: Option<&str>,
) -> bool {
    let uri: axum::http::Uri = "/execute".parse().expect("a path");
    let mut headers = axum::http::HeaderMap::new();
    for (name, value) in signed_request_headers(
        key,
        &state.identity.principal_id(),
        "POST",
        "/execute",
        b"{}",
    ) {
        headers.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            value.parse().expect("a header value"),
        );
    }
    let principal = crate::auth::verify_request_arriving(
        state,
        crate::auth::Arrival::Network,
        "POST",
        &uri,
        &headers,
        b"{}",
    )
    .unwrap_or_else(|error| panic!("the request is not admitted: {error}"));
    let at_gate = ryeos_runtime::grant_check::CallerGrant::at_gate(
        principal.caller_grant.as_ref(),
        &principal.scopes,
    );
    let terms = ryeos_app::service_gate::GateTerms {
        required_caps: vec![capability.to_owned()],
        exact: false,
        named: Vec::new(),
        requires_fresh_act: false,
    };
    let target = ryeos_runtime::grant_check::Target {
        owner: ryeos_runtime::grant_check::Owner::Known(owner.clone()),
        resource: resource.map(str::to_owned),
    };
    ryeos_app::service_gate::decide(
        &ryeos_runtime::authorizer::Authorizer::new(),
        &at_gate,
        false,
        &terms,
        &target,
    )
    .is_ok()
}
