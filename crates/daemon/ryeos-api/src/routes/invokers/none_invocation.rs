//! Auth invoker for the `none` verifier.
//!
//! Produces the keyless principal: no identity, holding the node's no-key
//! role. Used for routes a caller reaches without a key.

use std::collections::BTreeMap;

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteInvocationContext, RouteInvocationContract,
    RouteInvocationOutput, RouteInvocationResult, RoutePrincipal,
};

pub struct CompiledNoneVerifier;

static NONE_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Principal,
    principal: PrincipalPolicy::Forbidden,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledNoneVerifier {
    fn contract(&self) -> &'static RouteInvocationContract {
        &NONE_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        keyless_principal(&ctx.state, format!("route:{}", ctx.route_id))
            .map(RouteInvocationResult::Principal)
    }
}

/// The principal a request that carries no node key arrives as: `id`, not
/// verified, holding the node's no-key role (see [`no_key_holding`]).
pub fn keyless_principal(
    state: &ryeos_app::state::AppState,
    id: String,
) -> Result<RoutePrincipal, RouteDispatchError> {
    let (scopes, grant) = no_key_holding(state)?;
    Ok(RoutePrincipal {
        id,
        scopes,
        verifier_key: "none",
        verified: false,
        authorized_key_class: None,
        authenticated_origin_site_id: None,
        authenticated_grant_authority: None,
        minted_session_grant: None,
        source_address: None,
        metadata: BTreeMap::from([(
            crate::routes::invocation::CALLER_GRANT_METADATA_KEY.to_owned(),
            grant,
        )]),
    })
}

/// What a caller that carries no node key holds: the no-key role the live
/// `caller_roles` policy names, read now. It has no identity, so it owns no
/// record; the role's capabilities that reach any owner are its scopes, and
/// the grant rides in the principal's metadata. There is no caller that holds
/// nothing: a role that does not read refuses the request.
pub(crate) fn no_key_grant_now(
    state: &ryeos_app::state::AppState,
) -> Result<ryeos_runtime::grant_check::CallerGrant, RouteDispatchError> {
    let unavailable =
        |cause: String| RouteDispatchError::Internal(format!("no_key_role_unavailable: {cause}"));
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy>()
        .map_err(|error| unavailable(format!("{error:#}")))?;
    let grant = ryeos_node_runtime::role_gate::no_key_grant(
        &state.engine,
        policy,
        state.identity.fingerprint(),
    )
    .map_err(|refusal| unavailable(format!("{}: {refusal}", refusal.code())))?;
    Ok(grant)
}

/// [`no_key_grant_now`] as a principal carries it: the role's capabilities
/// that reach any owner as scopes, and the grant encoded for its metadata.
pub(crate) fn no_key_holding(
    state: &ryeos_app::state::AppState,
) -> Result<(Vec<String>, String), RouteDispatchError> {
    let unavailable =
        |cause: String| RouteDispatchError::Internal(format!("no_key_role_unavailable: {cause}"));
    let grant = no_key_grant_now(state)?;
    let scopes = grant.unnarrowed_names();
    let grant = serde_json::to_string(&grant)
        .map_err(|error| unavailable(format!("encode the no-key grant: {error}")))?;
    Ok((scopes, grant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    /// The Store owner sits between the directory and the application so
    /// destructuring drops the application before the Store closes.
    fn build_test_state() -> (
        tempfile::TempDir,
        ryeos_app::test_support::TestStateStore,
        ryeos_app::state::AppState,
    ) {
        let tmpdir = tempfile::TempDir::new().unwrap();
        let runtime_db_path =
            ryeos_app::test_support::TestStateStore::runtime_state_dir(tmpdir.path())
                .join("runtime.sqlite3");
        let key_path = tmpdir.path().join("identity").join("node-key.pem");
        let config = ryeos_node_runtime::config::Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            db_path: runtime_db_path.clone(),
            uds_path: tmpdir.path().join("test.sock"),
            app_root: tmpdir.path().to_path_buf(),
            node_signing_key_path: key_path.clone(),
            authorized_keys_dir: tmpdir.path().join("auth"),
        };
        let identity = ryeos_node_runtime::identity::NodeIdentity::create(&key_path).unwrap();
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
            tmpdir.path(),
            signer,
            write_barrier.clone(),
            Arc::new(head_trust),
        )
        .unwrap();
        let state_store = std::sync::Arc::clone(store_owner.store());
        let engine = Arc::new(ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        ));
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
        let test_command_registry = Arc::new(
            ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap(),
        );
        let test_auth = Arc::new(ryeos_runtime::authorizer::Authorizer::new());
        let controller_lifetime = store_owner.controller_lifetime();
        let state = ryeos_app::state::AppState {
            config: Arc::new(config),
            daemon_build: ryeos_app::build_info::get(),
            isolation: Arc::new(
                ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
            ),
            state_store,
            engine,
            resolution_cache: std::sync::Arc::new(
                ryeos_app::resolution_cache::ResolutionCache::new(128),
            ),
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
            node_config: Arc::new(snapshot.clone()),
            external_placement_backends: Arc::new(Default::default()),
            external_candidate_connectors: Arc::new(Default::default()),
            external_provider_configurations: Arc::new(Default::default()),
            external_candidate_imports: Arc::new(Default::default()),
            node_policy: Arc::new(
                ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                    ryeos_node_runtime::node_policy::shipped_caller_roles_record(),
                    ryeos_node_runtime::node_policy::default_launch_trust_record(),
                    ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                    ryeos_node_runtime::node_policy::shipped_thread_attachments_record(),
                    ryeos_node_runtime::node_policy::shipped_approval_ceiling_record(),
                    ryeos_node_runtime::node_policy::shipped_candidate_integration_record(),
                    Arc::new(
                        ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(
                        ),
                    ),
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
            persistent_sessions: Arc::new(
                ryeos_app::persistent_session::PersistentSessionPool::new(),
            ),
            execution_resources: Arc::new(
                ryeos_app::execution_resources::ExecutionResourcePool::deny_all(),
            ),
            scoped_producer_authorities: Arc::new(Default::default()),
            scoped_producer_processes: Arc::new(Default::default()),
            qualification_workspace_custody: Arc::new(Default::default()),
        };
        (tmpdir, store_owner, state)
    }

    #[tokio::test]
    async fn a_keyless_caller_whose_no_key_role_does_not_read_is_refused() {
        let compiled = CompiledNoneVerifier;
        let (_tmp, _store_owner, state) = build_test_state();
        let ctx = crate::routes::invocation::RouteInvocationContext {
            route_id: "test-route".into(),
            method: axum::http::Method::GET,
            uri: "/test".parse().unwrap(),
            captures: BTreeMap::new(),
            headers: axum::http::HeaderMap::new(),
            body_raw: vec![],
            input: serde_json::Value::Null,
            principal: None,
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(crate::routes::webhook_dedupe::WebhookDedupeStore::new()),
            arrival: Default::default(),
        };
        // This state installs no bundle, so the policy's `no-key` role is not
        // one it can read: the request is refused, never run holding nothing.
        let refusal = match compiled.invoke(ctx).await {
            Err(RouteDispatchError::Internal(detail)) => detail,
            Err(other) => panic!("unexpected refusal {other:?}"),
            Ok(result) => panic!("admitted: {:?}", result.variant_name()),
        };
        assert!(refusal.starts_with("no_key_role_unavailable"), "{refusal}");
    }
}
