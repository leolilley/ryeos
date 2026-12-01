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
pub fn build_test_state_with_bundles() -> (tempfile::TempDir, TestStateStore, AppState) {
    build_test_state_with_engine(Arc::new(build_live_bundle_engine()))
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
        *identity.verifying_key(),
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
    let trust_store = ryeos_engine::test_support::live_trust_store();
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

fn build_test_state_with_hosted_policy_choices(
    admission_enabled: bool,
    token_ttl_secs: u64,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let (tmpdir, store_owner, mut state) = build_test_state();
    state.node_policy = Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            ryeos_node_runtime::node_policy::default_launch_trust_record(),
            ryeos_node_runtime::node_policy::shipped_client_address_record(),
            ryeos_node_runtime::node_policy::default_authorization_record(),
            ryeos_node_runtime::node_policy::shipped_event_storage_record(),
            ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
            ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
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
            empty_membership_record(),
        ]),
    );
    (tmpdir, store_owner, state)
}

/// The membership policy every shipped profile carries: no class.
pub fn empty_membership_record() -> Arc<dyn ryeos_node_runtime::node_policy::ErasedNodePolicy> {
    Arc::new(
        ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy {
            schema: 1,
            classes: Default::default(),
        },
    )
}

/// Replace the state's membership policy with one that names each `(id,
/// scope ceiling)` as a class. Every other field of a class is stated, as the
/// policy requires.
pub fn set_membership_classes(state: &mut AppState, classes: &[(&str, &[&str])]) {
    let classes = classes
        .iter()
        .map(|(id, ceiling)| (*id, *ceiling, &["surface:ryeos/ui/member-home"][..]))
        .collect::<Vec<_>>();
    set_membership_classes_with_surfaces(state, &classes);
}

/// [`set_membership_classes`] with each class's Surfaces stated: `(id, scope
/// ceiling, surfaces)`.
pub fn set_membership_classes_with_surfaces(
    state: &mut AppState,
    classes: &[(&str, &[&str], &[&str])],
) {
    let classes = classes
        .iter()
        .map(|(id, ceiling, surfaces)| {
            (
                (*id).to_owned(),
                serde_json::json!({
                    "admitted_through": ["admission_token"],
                    "scope_ceiling": ceiling,
                    "surfaces": surfaces,
                    "execute_allowlist": [],
                    "runtime_cap_bundles_reviewed": [],
                    "interpreter_products": [],
                    "quotas": {
                        "sessions": 2,
                        "requests_per_minute": 60,
                        "max_request_bytes": 1_048_576,
                        "max_response_bytes": 1_048_576,
                        "enrolled_keys": 3,
                        "storage_bytes": null,
                        "live_threads": 0,
                        "schedules": 0,
                        "provider_contacts_per_day": 0
                    },
                    "lifetime": {
                        "session_sliding_days": 7,
                        "retention_days_after_last_renewal": 90,
                        "purge_after_retention": true
                    },
                    "directory_listed_by_default": false,
                    "self_enrolment": {"enabled": false}
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let policy: ryeos_node_runtime::node_policy::sections::membership::MembershipPolicy =
        serde_json::from_value(serde_json::json!({"schema": 1, "classes": classes}))
            .expect("test membership classes parse");
    policy.validate().expect("test membership classes validate");
    state.node_policy = Arc::new(
        (*state.node_policy)
            .clone()
            .with_test_record(Arc::new(policy)),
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
        extensions: Arc::new(ryeos_app::extension_state::ExtensionState::new()),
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
                ryeos_node_runtime::node_policy::default_authorization_record(),
                ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                ryeos_node_runtime::node_policy::shipped_bundle_staging_record(),
                ryeos_node_runtime::node_policy::shipped_publication_lane_record(),
                Arc::new(
                    ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
                ),
                Arc::new(test_object_closure_policy()),
                empty_membership_record(),
            ]),
        ),
        vault: Arc::new(ryeos_app::vault::EmptyVault),
        provider_env: std::sync::Arc::new(ryeos_app::vault::ProviderEnvironment::none()),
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
        schema: 1,
        max_roots: 256,
        max_objects: 32_768,
        max_blobs: 32_768,
        max_object_bytes: 32 * 1024 * 1024,
        max_total_object_bytes: 64 * 1024 * 1024,
        max_blob_bytes: 128 * 1024 * 1024,
        max_total_blob_bytes: 128 * 1024 * 1024,
        max_response_bytes: 256 * 1024 * 1024,
        max_links_per_object: 100_000,
        local_verification: None,
    }
}

/// A key admitted into membership class `class` the way an admission-token
/// claim admits one: a claimed token record that keeps the class, and a grant
/// whose `granted_by` names that record. The class itself is the caller's to
/// declare (see [`set_membership_classes_with_surfaces`]). Returns the key's
/// principal id (`fp:` form).
pub fn admit_key_into_class(
    state: &AppState,
    key: &lillux::crypto::SigningKey,
    class: &str,
    scopes: &[&str],
) -> String {
    use base64::Engine as _;
    let vk = key.verifying_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let hash = lillux::cas::sha256_hex(format!("test-admission-{fp}").as_bytes());
    let dir = state.config.app_root.join(".ryeos/node/admission/tokens");
    std::fs::create_dir_all(&dir).expect("admission token directory");
    let body = format!(
        "version = {}\ntoken_hash = \"{hash}\"\nscopes = [\"ryeos.fetch.item.read\"]\nexpires_at_unix = 4102444800\nclass = \"local_client\"\nmembership_class = \"{class}\"\n",
        ryeos_core_tools::actions::authorize::ADMISSION_TOKEN_FORMAT_VERSION
    );
    std::fs::write(
        dir.join(format!("{hash}.claimed")),
        ryeos_node_runtime::identity::sign_node_toml(&body, &state.identity),
    )
    .expect("claimed token record");
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.as_bytes()),
        &scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>(),
        "member-test",
        &format!("admission:{}", &hash[..12]),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .expect("member grant");
    if fp.starts_with("fp:") {
        fp
    } else {
        format!("fp:{fp}")
    }
}

/// A gzip-compressed tar holding each directory in `directories` and each
/// regular file in `files` as `(path, bytes, mode)`, in the order given. For
/// tests that serve real activation archives.
pub fn tar_gz(directories: &[&str], files: &[(&str, &[u8], u32)]) -> std::io::Result<Vec<u8>> {
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut tar = tar::Builder::new(gzip);
    for directory in directories {
        let mut header = tar::Header::new_gnu();
        header.set_path(directory)?;
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_cksum();
        tar.append(&header, std::io::empty())?;
    }
    for (path, bytes, mode) in files {
        let mut header = tar::Header::new_gnu();
        header.set_path(path)?;
        header.set_size(bytes.len() as u64);
        header.set_mode(*mode);
        header.set_cksum();
        tar.append(&header, *bytes)?;
    }
    tar.into_inner()?.finish()
}
