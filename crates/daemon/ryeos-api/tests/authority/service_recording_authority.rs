use ryeos_api::test_support as test_state;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use axum::http::{HeaderMap, Method};
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RouteInvocationResult, RoutePrincipal,
};
use ryeos_api::routes::invokers::none_invocation::keyless_principal;
use ryeos_api::routes::invokers::service_invocation::CompiledServiceInvocation;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::service_registry::ServiceRegistry;
use ryeos_app::state::AppState;
use ryeos_engine::contracts::{
    EffectivePrincipal, ExecutionHints, PlanContext, Principal, ProjectContext,
};
use ryeos_executor::executor::{
    ExecutionContext, ExecutionMode, ServiceRecordingAuthoritySource, ServiceRecordingContext,
    execute_service,
};
use serde_json::{Value, json};

static HANDLER_CALLS: AtomicUsize = AtomicUsize::new(0);

/// A service whose signed item records a thread and that a verified key
/// reaches: the shipped keyless services record nothing.
const RECORDED_SERVICE: &str = "service:remote-worker-workflows/start";
const RECORDED_ENDPOINT: &str = "remote-worker-workflows.start";

fn recorded_input() -> Value {
    json!({
        "workflow_ref": "workflow:test/recorded",
        "credential_profile_id": "profile-test",
        "task": {},
        "target_product_selections": [],
    })
}

/// The node's operator as a verified route principal: a key that acts for an
/// identity, so a run recorded for it has an owner.
fn operator_route_principal(state: &AppState, route: &str) -> RoutePrincipal {
    let id =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("the node's operator")
            .principal_id();
    let mut principal = RoutePrincipal::anonymous(id, "ryeos_signed");
    principal.scopes = vec!["*".to_owned()];
    principal.verified = true;
    principal.authorized_key_class =
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient);
    let _ = route;
    principal
}

async fn invoke_recorded(
    state: &AppState,
    route_id: &str,
) -> Result<RouteInvocationResult, ryeos_api::route_error::RouteDispatchError> {
    CompiledServiceInvocation {
        service_ref: RECORDED_SERVICE.to_string(),
        subject_kind: "service".to_string(),
        endpoint: RECORDED_ENDPOINT.to_string(),
    }
    .invoke(RouteInvocationContext {
        route_id: route_id.into(),
        method: Method::POST,
        uri: format!("/{route_id}").parse().unwrap(),
        captures: Default::default(),
        headers: HeaderMap::new(),
        body_raw: Vec::new(),
        input: recorded_input(),
        principal: Some(operator_route_principal(state, route_id)),
        workspace_lifeline: None,
        launch_timings: None,
        state: state.clone(),
        publication: None,
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
        arrival: Default::default(),
    })
    .await
}

fn counting_handler(
    _params: Value,
    _context: HandlerContext,
    _proof: ryeos_runtime::grant_check::Proof,
    _state: Arc<AppState>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>> {
    HANDLER_CALLS.fetch_add(1, Ordering::SeqCst);
    Box::pin(async { Ok(json!({"unexpected": true})) })
}

fn route_handler(
    _params: Value,
    _context: HandlerContext,
    _proof: ryeos_runtime::grant_check::Proof,
    _state: Arc<AppState>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>> {
    Box::pin(async { Ok(json!({"admitted": true})) })
}

fn failing_route_handler(
    _params: Value,
    _context: HandlerContext,
    _proof: ryeos_runtime::grant_check::Proof,
    _state: Arc<AppState>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>> {
    Box::pin(async {
        Err(anyhow::Error::new(HandlerError::Conflict(
            "authored route conflict".to_string(),
        )))
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn unrecorded_only_rejects_a_recorded_service_before_handler_effects() {
    ryeos_engine::skip_without_live_bundles!();
    HANDLER_CALLS.store(0, Ordering::SeqCst);
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw(RECORDED_ENDPOINT, counting_handler);
    state.services = Arc::new(services);

    // The claim and the other keyless services record nothing, so a recorded
    // service is reached by a caller whose scopes cover it.
    let principal = Principal {
        fingerprint: "fp:service-recording-test".to_string(),
        scopes: vec!["*".to_owned()],
    };
    let execution = ExecutionContext {
        principal_fingerprint: principal.fingerprint.clone(),
        caller_scopes: principal.scopes.clone(),
        caller_grant: None,
        engine: state.engine.clone(),
        plan_ctx: PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            requested_by: EffectivePrincipal::Local(principal),
            project_context: ProjectContext::None,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        },
        disclosure_class: ryeos_node_runtime::disclosure::DisclosureClass::Operator,
        handler_dispatch_refs: Vec::new(),
        requested_call: None,
    };

    let error = match execute_service(
        RECORDED_SERVICE,
        recorded_input(),
        ExecutionMode::Live,
        &execution,
        &state,
        ServiceRecordingContext {
            authority_source: ServiceRecordingAuthoritySource::UnrecordedOnly,
            usage_subject: None,
            usage_subject_asserted_by: None,
        },
    )
    .await
    {
        Ok(_) => panic!("recording-required service accepted an unrecorded-only caller"),
        Err(error) => error,
    };

    assert!(error.to_string().contains("unrecorded-only"));
    assert_eq!(
        HANDLER_CALLS.load(Ordering::SeqCst),
        0,
        "recording authority rejection must happen before handler dispatch"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn compiled_recorded_route_returns_thread_identity_and_persists_attribution() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw(RECORDED_ENDPOINT, route_handler);
    state.services = Arc::new(services);

    let result = invoke_recorded(&state, "workflow/start").await.unwrap();
    let RouteInvocationResult::Json { value, thread_id } = result else {
        panic!("compiled service route did not return JSON");
    };
    assert_eq!(value, json!({"admitted": true}));
    let thread_id = thread_id.expect("recorded route must return its durable thread id");

    let thread = state
        .state_store
        .get_thread(&thread_id)
        .unwrap()
        .expect("recorded route thread");
    assert_eq!(thread.status, "completed");
    let operator = operator_route_principal(&state, "workflow/start").id;
    // The run belongs to the identity of the key that called.
    let owner = state
        .state_store
        .thread_owner(&thread_id, &thread_id)
        .unwrap()
        .expect("a recorded run has an owner");
    assert_eq!(
        owner,
        state
            .engine
            .trust_store
            .owner_for(&operator)
            .unwrap()
            .principal
    );
    let created = state
        .state_store
        .replay_events(&thread_id, Some(&thread_id), None, 16, 1024 * 1024)
        .unwrap()
        .events
        .into_iter()
        .find(|event| event.event_type == ryeos_state::event_types::THREAD_CREATED)
        .expect("recorded route created event");
    assert_eq!(
        created.payload["usage_subject"],
        json!({"namespace": "route", "subject": "workflow/start"})
    );
    assert_eq!(created.payload["usage_subject_asserted_by"], operator);
}

#[tokio::test(flavor = "multi_thread")]
async fn public_identity_bootstrap_is_unrecorded() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    let invoker = CompiledServiceInvocation {
        service_ref: "service:identity/public_key".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "identity.public_key".to_string(),
    };
    let result = invoker
        .invoke(RouteInvocationContext {
            route_id: "identity/public-key".into(),
            method: Method::GET,
            uri: "/public-key".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({}),
            principal: Some(
                keyless_principal(&state, "route:identity/public-key".to_string()).unwrap(),
            ),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
        .unwrap();
    let RouteInvocationResult::Json { value, thread_id } = result else {
        panic!("public identity route did not return JSON");
    };
    assert!(value["principal_id"].as_str().is_some());
    assert_eq!(
        thread_id, None,
        "audience discovery must not create a thread"
    );
}

/// A recorded route's answer names its durable thread, success or failure:
/// the invoker returns the thread id the HTTP layer puts in the
/// `x-ryeos-thread-id` header.
#[tokio::test(flavor = "multi_thread")]
async fn failed_recorded_route_exposes_the_failed_thread_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw(RECORDED_ENDPOINT, failing_route_handler);
    state.services = Arc::new(services);

    let error = match invoke_recorded(&state, "workflow/start-failure").await {
        Ok(_) => panic!("the failing handler answered"),
        Err(error) => error,
    };
    let ryeos_api::route_error::RouteDispatchError::Structured {
        status, thread_id, ..
    } = error
    else {
        panic!("expected a structured failure carrying its thread: {error}");
    };
    assert_eq!(status, axum::http::StatusCode::CONFLICT.as_u16());
    let thread_id = thread_id.expect("a failed recorded route names its thread");
    let thread = state
        .state_store
        .get_thread(&thread_id)
        .unwrap()
        .expect("the failure names a durable thread");
    assert_eq!(thread.status, "failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn anonymous_cap_protected_route_is_unauthorized_before_service_execution() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    let invoker = CompiledServiceInvocation {
        service_ref: "service:threads/cancel".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "threads.cancel".to_string(),
    };
    let error = match invoker
        .invoke(RouteInvocationContext {
            route_id: "threads/cancel".into(),
            method: Method::POST,
            uri: "/threads/cancel".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({"thread_id": "T-route-cap-denial"}),
            principal: Some(RoutePrincipal {
                id: "route:threads/cancel".to_string(),
                scopes: Vec::new(),
                verifier_key: "none",
                verified: false,
                authorized_key_class: None,
                authenticated_origin_site_id: None,
                authenticated_grant_authority: None,
                minted_session_grant: None,
                source_address: None,
                metadata: Default::default(),
            }),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
    {
        Ok(_) => panic!("anonymous cap-protected route accepted without authentication"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        ryeos_api::route_error::RouteDispatchError::Unauthorized
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticated_route_cap_denial_is_forbidden_without_a_durable_thread() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_bundles();
    let invoker = CompiledServiceInvocation {
        service_ref: "service:threads/cancel".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "threads.cancel".to_string(),
    };
    let error = match invoker
        .invoke(RouteInvocationContext {
            route_id: "threads/cancel".into(),
            method: Method::POST,
            uri: "/threads/cancel".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({"thread_id": "T-route-cap-denial"}),
            principal: Some(RoutePrincipal {
                id: "route:test-denied".to_string(),
                scopes: Vec::new(),
                verifier_key: "ryeos_signed",
                verified: true,
                authorized_key_class: Some(
                    ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient,
                ),
                authenticated_origin_site_id: None,
                authenticated_grant_authority: None,
                minted_session_grant: None,
                source_address: None,
                metadata: Default::default(),
            }),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
    {
        Ok(_) => panic!("authenticated caller without the authored cap was accepted"),
        Err(error) => error,
    };
    match error {
        ryeos_api::route_error::RouteDispatchError::Structured {
            status, thread_id, ..
        } => {
            assert_eq!(status, axum::http::StatusCode::FORBIDDEN.as_u16());
            assert!(
                thread_id.is_none(),
                "pre-admission cap denial must not claim a durable audit root"
            );
        }
        other => panic!("expected structured cap denial, got {other}"),
    }
}

/// A browser session is unverified too, and its minted grant may cover the
/// service; only a principal from the `none` verifier takes the keyless
/// pass, so the session is still refused before the service runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_session_does_not_take_the_keyless_pass_on_a_compiled_service_route() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw("admission.claim", route_handler);
    state.services = Arc::new(services);
    let invoker = CompiledServiceInvocation {
        service_ref: "service:admission/claim".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "admission.claim".to_string(),
    };
    let session = RoutePrincipal {
        id: "session:s-keyless-pass".to_string(),
        scopes: Vec::new(),
        verifier_key: "browser_session",
        verified: false,
        authorized_key_class: None,
        authenticated_origin_site_id: None,
        authenticated_grant_authority: None,
        minted_session_grant: Some(ryeos_app::handler_context::MintedSessionGrant {
            session_id: "s-keyless-pass".to_owned(),
            granted_caps: vec!["ryeos.execute.service.admission/claim".to_owned()],
        }),
        source_address: None,
        metadata: Default::default(),
    };
    let result = invoker
        .invoke(RouteInvocationContext {
            route_id: "admission/claim".into(),
            method: Method::POST,
            uri: "/admission/claim".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({}),
            principal: Some(session),
            workspace_lifeline: None,
            launch_timings: None,
            state,
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await;
    assert!(
        matches!(
            result,
            Err(ryeos_api::route_error::RouteDispatchError::Unauthorized)
        ),
        "a browser session took the keyless pass"
    );
}
