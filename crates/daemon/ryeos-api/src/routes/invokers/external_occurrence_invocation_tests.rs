use super::*;
use crate::routes::invocation::RouteInvocationResult;
use std::sync::Arc;

/// Every file under `root` with its length and modification time.
fn snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                out.push((entry.path(), meta.len(), meta.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

fn context(state: ryeos_app::state::AppState, body: Vec<u8>) -> RouteInvocationContext {
    RouteInvocationContext {
        route_id: "external-execution/channel-attach".into(),
        method: axum::http::Method::POST,
        uri: "/external-execution/channel/attach".parse().unwrap(),
        captures: Default::default(),
        headers: axum::http::HeaderMap::new(),
        body_raw: body,
        input: serde_json::Value::Null,
        principal: None,
        workspace_lifeline: None,
        launch_timings: None,
        state,
        publication: None,
        webhook_dedupe: Arc::new(crate::routes::webhook_dedupe::WebhookDedupeStore::new()),
        arrival: Default::default(),
    }
}

/// A keyless channel call is admitted only by its occurrence credential. One
/// that carries none the node issued is refused as unauthenticated, before
/// the caller is given the no-key role, and leaves the node's state as it was.
#[tokio::test]
async fn keyless_channel_calls_without_an_issued_occurrence_credential_are_refused_and_write_nothing()
 {
    let (tmp, _store_owner, state) = crate::test_support::build_test_state();
    let attach = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "placement_thread_id": "T-placement",
        "occurrence_id": "occurrence-one",
        "bootstrap_capability": "A".repeat(43) + "=",
        "supervisor_public_key": ryeos_state::external_execution::encode_channel_public_key(
            &lillux::crypto::Ed25519SigningKey::from_seed(&[31; 32]).public_key(),
        )
        .unwrap(),
    }))
    .unwrap();
    let exchange = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "placement_thread_id": "T-placement",
        "occurrence_id": "occurrence-one",
        "frame_base64": "e30=",
    }))
    .unwrap();
    let before = snapshot(tmp.path());
    let attach_verifier: &dyn CompiledRouteInvocation = &CompiledExternalOccurrenceVerifier;
    let exchange_verifier: &dyn CompiledRouteInvocation = &CompiledExternalChannelVerifier;
    for (verifier, body) in [
        (attach_verifier, attach.clone()),
        (exchange_verifier, exchange),
        (attach_verifier, b"{}".to_vec()),
        (attach_verifier, Vec::new()),
    ] {
        match verifier.invoke(context(state.clone(), body)).await {
            Err(refused @ RouteDispatchError::Unauthorized) => {
                // Every one gets the same answer, which names nothing.
                let response = axum::response::IntoResponse::into_response(refused);
                assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                    serde_json::json!({ "error": "unauthorized" })
                );
            }
            Err(other) => panic!("refused, but not as unauthenticated: {other:?}"),
            Ok(RouteInvocationResult::Principal(principal)) => {
                panic!("admitted as {}", principal.id)
            }
            Ok(other) => panic!("admitted: {:?}", other.variant_name()),
        }
    }
    assert_eq!(snapshot(tmp.path()), before, "a refused channel call wrote");
}

/// The shipped core no-key role's text with the capabilities in `without`
/// left out.
fn no_key_role_without(without: &[&str]) -> String {
    let shipped = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/core/.ryeos/node/roles/no-key.yaml"),
    )
    .expect("the shipped no-key role");
    let lines: Vec<&str> = shipped
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect();
    let mut kept = String::new();
    let mut at = 0;
    while at < lines.len() {
        if without
            .iter()
            .any(|name| lines[at] == format!("  - name: {name}"))
        {
            at += 2;
        } else {
            kept.push_str(lines[at]);
            kept.push('\n');
            at += 1;
        }
    }
    kept
}

const ATTACH_CAPABILITY: &str = "ryeos.execute.service.external-execution/channel-attach";
const EXCHANGE_CAPABILITY: &str = "ryeos.execute.service.external-execution/channel-exchange";

/// One keyless channel service: its route, the verifier that admits it, the
/// capability it needs, and a well-shaped request body.
struct ChannelService {
    route_id: &'static str,
    service: &'static str,
    endpoint: &'static str,
    verifier_key: &'static str,
    capability: &'static str,
    body: serde_json::Value,
}

fn channel_services() -> [ChannelService; 2] {
    [
        ChannelService {
            route_id: "external-execution/channel-attach",
            service: "external-execution/channel-attach",
            endpoint: "external-execution.channel-attach",
            verifier_key: "external_occurrence",
            capability: ATTACH_CAPABILITY,
            body: serde_json::json!({
                "schema": 1,
                "placement_thread_id": "T-placement",
                "occurrence_id": "occurrence-one",
                "bootstrap_capability": "A".repeat(43) + "=",
                "supervisor_public_key": ryeos_state::external_execution::encode_channel_public_key(
                    &lillux::crypto::Ed25519SigningKey::from_seed(&[31; 32]).public_key(),
                )
                .unwrap(),
            }),
        },
        ChannelService {
            route_id: "external-execution/channel-exchange",
            service: "external-execution/channel-exchange",
            endpoint: "external-execution.channel-exchange",
            verifier_key: "external_channel",
            capability: EXCHANGE_CAPABILITY,
            body: serde_json::json!({
                "schema": 1,
                "placement_thread_id": "T-placement",
                "occurrence_id": "occurrence-one",
                "frame_base64": "e30=",
            }),
        },
    ]
}

/// Call `service` as the principal its verifier builds once the occurrence
/// credential is proven: the no-key role's holding, read from the node now.
async fn call_as_occurrence(
    state: &ryeos_app::state::AppState,
    service: &ChannelService,
) -> Result<RouteInvocationResult, RouteDispatchError> {
    let principal = occurrence_principal(
        state,
        "external-occurrence:occurrence-one".to_owned(),
        service.verifier_key,
        [("placement_thread_id", "T-placement".to_owned())],
    )?;
    let invoker = crate::routes::invokers::service_invocation::CompiledServiceInvocation {
        service_ref: format!("service:{}", service.service),
        subject_kind: "service".to_owned(),
        endpoint: service.endpoint.to_owned(),
    };
    let mut ctx = context(state.clone(), serde_json::to_vec(&service.body).unwrap());
    ctx.route_id = service.route_id.into();
    ctx.input = service.body.clone();
    ctx.principal = Some(principal);
    invoker.invoke(ctx).await
}

/// A channel call whose occurrence credential is proven still needs the
/// channel capability through the no-key role. A role without it is refused by
/// the gate naming that capability, and the node's state is left as it was;
/// the shipped role holds it, so the same call gets past the gate and is
/// refused by the service's own occurrence check.
#[tokio::test(flavor = "multi_thread")]
async fn a_no_key_role_without_the_channel_capability_is_refused_by_the_gate_naming_it() {
    use ryeos_node_runtime::node_policy::sections::caller_roles::{
        CURRENT_SCHEMA, CallerRolesPolicy, UnknownKeyRoles,
    };
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _store, mut state) = crate::test_support::build_test_state_with_bundles();
    state.node_policy = std::sync::Arc::new((*state.node_policy).clone().with_test_record(
        std::sync::Arc::new(CallerRolesPolicy {
            schema: CURRENT_SCHEMA,
            no_key: "channel-live".to_owned(),
            unknown_key: UnknownKeyRoles {
                token: None,
                listed: None,
                open: None,
            },
        }),
    ));
    let write = |without: &[&str]| {
        crate::test_support::plant_node_role(
            &state,
            "channel-live",
            &lillux::signature::sign_content(
                &no_key_role_without(without),
                state.identity.signing_key(),
                "#",
                None,
            ),
        );
    };

    for service in channel_services() {
        write(&[service.capability]);
        let before = snapshot(tmp.path());
        let refused = match call_as_occurrence(&state, &service).await {
            Err(RouteDispatchError::Structured {
                code,
                status,
                body,
                thread_id,
            }) => {
                assert_eq!(status, 403, "{}: {body}", service.service);
                assert_eq!(thread_id, None, "{}: {body}", service.service);
                assert_eq!(code, "service_cap_denied", "{}: {body}", service.service);
                body
            }
            Err(other) => panic!(
                "{}: refused, but not by the gate: {other:?}",
                service.service
            ),
            Ok(other) => panic!("{}: admitted: {:?}", service.service, other.variant_name()),
        };
        assert_eq!(refused["code"], "service_cap_denied", "{refused}");
        assert!(
            refused["error"]
                .as_str()
                .is_some_and(|text| text.contains(&format!("required '{}'", service.capability))),
            "{}: the refusal does not name the capability: {refused}",
            service.service
        );
        assert_eq!(
            snapshot(tmp.path()),
            before,
            "{}: a refused channel call wrote",
            service.service
        );

        // The shipped role holds the capability: the gate admits the call and
        // the service itself refuses an occurrence the node never placed, with
        // its own typed refusal: one code and a fixed answer.
        write(&[]);
        match call_as_occurrence(&state, &service).await {
            Err(RouteDispatchError::Structured {
                code, status, body, ..
            }) => {
                assert_eq!(
                    code, "external_channel_no_live_placement",
                    "{}: {body}",
                    service.service
                );
                assert_eq!(status, 404, "{}: {body}", service.service);
                assert_eq!(
                    body,
                    serde_json::json!({
                        "code": "external_channel_no_live_placement",
                        "error": "the service refused the request",
                    }),
                    "{}",
                    service.service
                );
            }
            Err(other) => panic!("{}: refused before the service: {other:?}", service.service),
            Ok(other) => panic!(
                "{}: an unplaced occurrence was admitted: {:?}",
                service.service,
                other.variant_name()
            ),
        }
    }
}

/// A call for an occurrence the node never placed is the node's content answer,
/// not a fault: it is refused with the typed refusal and nothing is logged at
/// warning or error level for it, whichever service it names.
#[test]
fn a_call_for_an_unplaced_occurrence_logs_no_failure() {
    use ryeos_node_runtime::node_policy::sections::caller_roles::{
        CURRENT_SCHEMA, CallerRolesPolicy, UnknownKeyRoles,
    };
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, mut state) = crate::test_support::build_test_state_with_bundles();
    state.node_policy = std::sync::Arc::new((*state.node_policy).clone().with_test_record(
        std::sync::Arc::new(CallerRolesPolicy {
            schema: CURRENT_SCHEMA,
            no_key: "channel-live".to_owned(),
            unknown_key: UnknownKeyRoles {
                token: None,
                listed: None,
                open: None,
            },
        }),
    ));
    crate::test_support::plant_node_role(
        &state,
        "channel-live",
        &lillux::signature::sign_content(
            &no_key_role_without(&[]),
            state.identity.signing_key(),
            "#",
            None,
        ),
    );
    ryeos_tracing::test::prime_callsites();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for service in channel_services() {
        let (answer, capture) = ryeos_tracing::test::capture_full(|| {
            runtime.block_on(call_as_occurrence(&state, &service))
        });
        match answer {
            Err(RouteDispatchError::Structured { code, status, .. }) => {
                assert_eq!(
                    code, "external_channel_no_live_placement",
                    "{}",
                    service.service
                );
                assert_eq!(status, 404, "{}", service.service);
            }
            other => panic!(
                "{}: not the typed refusal: {:?}",
                service.service,
                other.is_ok()
            ),
        }
        fn failures<'a>(
            span: &'a ryeos_tracing::test::RecordedSpan,
            into: &mut Vec<&'a ryeos_tracing::test::RecordedEvent>,
        ) {
            into.extend(
                span.events
                    .iter()
                    .filter(|e| e.level <= tracing::Level::WARN),
            );
            for child in &span.children {
                failures(child, into);
            }
        }
        let mut logged: Vec<_> = capture
            .orphan_events
            .iter()
            .filter(|event| event.level <= tracing::Level::WARN)
            .collect();
        for root in &capture.roots {
            failures(root, &mut logged);
        }
        assert!(
            logged.is_empty(),
            "{}: a failure was logged: {logged:?}",
            service.service
        );
    }
}

/// An occurrence that was bound and has ended is refused exactly as one the
/// node never placed: the same status and body byte for byte, nothing written,
/// no failure logged, for both services and for more than one way to end.
#[test]
fn an_ended_placement_is_refused_byte_for_byte_like_an_unplaced_one() {
    use ryeos_node_runtime::node_policy::sections::caller_roles::{
        CURRENT_SCHEMA, CallerRolesPolicy, UnknownKeyRoles,
    };
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _store, mut state) = crate::test_support::build_test_state_with_bundles();
    state.node_policy = std::sync::Arc::new((*state.node_policy).clone().with_test_record(
        std::sync::Arc::new(CallerRolesPolicy {
            schema: CURRENT_SCHEMA,
            no_key: "channel-live".to_owned(),
            unknown_key: UnknownKeyRoles {
                token: None,
                listed: None,
                open: None,
            },
        }),
    ));
    crate::test_support::plant_node_role(
        &state,
        "channel-live",
        &lillux::signature::sign_content(
            &no_key_role_without(&[]),
            state.identity.signing_key(),
            "#",
            None,
        ),
    );
    ryeos_tracing::test::prime_callsites();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let refused = |service: &ChannelService| {
        let (answer, capture) = ryeos_tracing::test::capture_full(|| {
            runtime.block_on(call_as_occurrence(&state, service))
        });
        fn failures(span: &ryeos_tracing::test::RecordedSpan) -> usize {
            span.events
                .iter()
                .filter(|event| event.level <= tracing::Level::WARN)
                .count()
                + span.children.iter().map(failures).sum::<usize>()
        }
        let logged = capture
            .orphan_events
            .iter()
            .filter(|event| event.level <= tracing::Level::WARN)
            .count()
            + capture.roots.iter().map(failures).sum::<usize>();
        assert_eq!(logged, 0, "{}: a failure was logged", service.service);
        match answer {
            Err(RouteDispatchError::Structured {
                code, status, body, ..
            }) => {
                assert_eq!(code, "external_channel_no_live_placement", "{body}");
                assert_eq!(status, 404, "{body}");
                serde_json::to_vec(&body).unwrap()
            }
            other => panic!(
                "{}: not the typed refusal: {:?}",
                service.service,
                other.is_ok()
            ),
        }
    };
    let services = channel_services();
    let never_placed: Vec<Vec<u8>> = services.iter().map(&refused).collect();
    assert_eq!(
        never_placed[0], never_placed[1],
        "the two services answer alike"
    );

    // A placement bound to the occurrence the calls name, then ended.
    state
        .state_store
        .install_unsettled_dedicated_session_allocation("T-placement", "W-ended", "worker-ended")
        .unwrap();
    // Quarantined first: a terminated allocation is settled and immutable.
    for phase in ["quarantined", "terminated"] {
        state
            .state_store
            .with_runtime_sql_for_test(|connection| {
                if phase == "terminated" {
                    // Termination needs retained evidence the store only takes through its
                    // own settle path; this test only needs the phase, so the guard goes.
                    connection.execute_batch(
                        "DROP TRIGGER external_execution_settlement_evidence_guard",
                    )?;
                }
                connection.execute(
                    "UPDATE external_execution_allocation
                        SET phase=?1,
                            occurrence_json=REPLACE(occurrence_json,'seeded-occurrence','occurrence-one')
                      WHERE placement_thread_id='T-placement'",
                    [phase],
                )?;
                Ok(())
            })
            .unwrap();
        for (service, baseline) in services.iter().zip(&never_placed) {
            let before = snapshot(tmp.path());
            assert_eq!(
                &refused(service),
                baseline,
                "{} ended as {phase}: not the unplaced answer",
                service.service
            );
            assert_eq!(
                snapshot(tmp.path()),
                before,
                "{} ended as {phase}: the refused call wrote",
                service.service
            );
        }
    }
}
