use ryeos_api::test_support as test_state;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request};
use ryeos_api::api_state::ApiState;
use ryeos_api::routes::dispatcher::route_dispatcher;
use ryeos_api::routes::invocation::{
    CompiledRouteInvocation, RouteInvocationContext, RouteInvocationResult, RoutePrincipal,
};
use ryeos_api::routes::invokers::none_invocation::keyless_principal;
use ryeos_api::routes::invokers::service_invocation::CompiledServiceInvocation;
use ryeos_api::routes::response_modes::ResponseModeRegistry;
use ryeos_api::routes::webhook_dedupe::WebhookDedupeStore;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::service_registry::ServiceRegistry;
use ryeos_app::state::AppState;
use ryeos_engine::contracts::{
    EffectivePrincipal, ExecutionHints, PlanContext, Principal, ProjectContext,
};
use ryeos_engine::route_raw::{
    RawLimits, RawRequest, RawRequestBody, RawResponseSpec, RawRouteSpec,
};
use ryeos_executor::executor::{
    ExecutionContext, ExecutionMode, ServiceRecordingAuthoritySource, ServiceRecordingContext,
    execute_service,
};
use serde_json::{Value, json};

static HANDLER_CALLS: AtomicUsize = AtomicUsize::new(0);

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
    services.register_raw("admission.claim", counting_handler);
    state.services = Arc::new(services);

    let keyless = ryeos_app::state::test_support::keyless_context(&state);
    let principal = Principal {
        fingerprint: "fp:service-recording-test".to_string(),
        scopes: keyless.scopes.clone(),
    };
    let execution = ExecutionContext {
        principal_fingerprint: principal.fingerprint.clone(),
        caller_scopes: principal.scopes.clone(),
        caller_grant: keyless.caller_grant.clone(),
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
        requested_call: None,
    };

    let error = match execute_service(
        "service:admission/claim",
        json!({}),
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
    services.register_raw("admission.claim", route_handler);
    state.services = Arc::new(services);

    let invoker = CompiledServiceInvocation {
        service_ref: "service:admission/claim".to_string(),
        subject_kind: "service".to_string(),
        endpoint: "admission.claim".to_string(),
    };
    let principal = keyless_principal(&state, "route:identity/public-key".to_string()).unwrap();
    let result = invoker
        .invoke(RouteInvocationContext {
            route_id: "identity/public-key".into(),
            method: Method::GET,
            uri: "/identity/public-key".parse().unwrap(),
            captures: Default::default(),
            headers: HeaderMap::new(),
            body_raw: Vec::new(),
            input: json!({}),
            principal: Some(principal),
            workspace_lifeline: None,
            launch_timings: None,
            state: state.clone(),
            publication: None,
            webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
            arrival: Default::default(),
        })
        .await
        .unwrap();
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
        json!({"namespace": "route", "subject": "identity/public-key"})
    );
    assert_eq!(
        created.payload["usage_subject_asserted_by"],
        "route:identity/public-key"
    );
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

#[tokio::test(flavor = "multi_thread")]
async fn recorded_route_http_response_exposes_the_persisted_thread_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw("admission.claim", route_handler);
    state.services = Arc::new(services);

    let raw = RawRouteSpec {
        id: "identity/public-key".to_string(),
        path: "/public-key".to_string(),
        methods: ["GET".to_string()].into_iter().collect(),
        auth: "none".to_string(),
        auth_config: None,
        limits: RawLimits::default(),
        response: RawResponseSpec {
            mode: "json".to_string(),
            source: Some("service:admission/claim".to_string()),
            source_config: Value::Null,
            status: None,
            content_type: None,
            body_b64: None,
            frame_policy: false,
        },
        execute: None,
        request: RawRequest {
            body: RawRequestBody::None,
        },
        source_file: "/test/identity-public-key.yaml".into(),
        authority: None,
        required_caps: Vec::new(),
    };
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    let table = ryeos_api::routes::build_route_table(&[raw], &modes)
        .expect("compile recorded public route");
    let (mut composition, _) = ryeos_executor::SelectedInvocationCompositionBarrier::bootstrap();
    composition.arm_from_app_generation(&state).unwrap();
    let publication = composition.publication(Arc::new(state.clone())).unwrap();
    let api_state = ApiState {
        app: publication.app().clone(),
        public_routes: Arc::new(
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(
                &table,
            ),
        ),
        route_table: Arc::new(table),
        publication: Some(publication),
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
    };
    let response = route_dispatcher(
        State(api_state),
        Request::builder()
            .method(Method::GET)
            .uri("/public-key")
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40_000,
            ))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let thread_id = response
        .headers()
        .get("x-ryeos-thread-id")
        .expect("recorded HTTP route thread header")
        .to_str()
        .unwrap()
        .to_string();
    let thread = state
        .state_store
        .get_thread(&thread_id)
        .unwrap()
        .expect("header references a durable thread");
    assert_eq!(thread.status, "completed");
    assert_eq!(
        composition.close(),
        ryeos_executor::SelectedRootClose::Closed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_recorded_route_http_response_exposes_the_failed_thread_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) = test_state::build_test_state_with_bundles();
    let mut services = ServiceRegistry::new();
    services.register_raw("admission.claim", failing_route_handler);
    state.services = Arc::new(services);

    let raw = RawRouteSpec {
        id: "identity/public-key-failure".to_string(),
        path: "/public-key-failure".to_string(),
        methods: ["GET".to_string()].into_iter().collect(),
        auth: "none".to_string(),
        auth_config: None,
        limits: RawLimits::default(),
        response: RawResponseSpec {
            mode: "json".to_string(),
            source: Some("service:admission/claim".to_string()),
            source_config: Value::Null,
            status: None,
            content_type: None,
            body_b64: None,
            frame_policy: false,
        },
        execute: None,
        request: RawRequest {
            body: RawRequestBody::None,
        },
        source_file: "/test/identity-public-key-failure.yaml".into(),
        authority: None,
        required_caps: Vec::new(),
    };
    let modes = ResponseModeRegistry::with_builtins(Arc::new(state.engine.kinds.clone()));
    let table = ryeos_api::routes::build_route_table(&[raw], &modes)
        .expect("compile failing recorded public route");
    let api_state = ApiState {
        app: Arc::new(state.clone()),
        public_routes: Arc::new(
            ryeos_api::routes::public_limits::PublicRouteLimiter::naming_every_keyless_route(
                &table,
            ),
        ),
        route_table: Arc::new(table),
        publication: None,
        webhook_dedupe: Arc::new(WebhookDedupeStore::new()),
    };
    let response = route_dispatcher(
        State(api_state),
        Request::builder()
            .method(Method::GET)
            .uri("/public-key-failure")
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40_000,
            ))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
    let thread_id = response
        .headers()
        .get("x-ryeos-thread-id")
        .expect("failed recorded route thread header")
        .to_str()
        .unwrap()
        .to_string();
    let thread = state
        .state_store
        .get_thread(&thread_id)
        .unwrap()
        .expect("failure header references a durable thread");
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
