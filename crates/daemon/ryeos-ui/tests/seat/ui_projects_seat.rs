//! Seat-auth gate coverage for the ryeos UI project registry handlers.
//!
//! The project registry is node-global and its gates accept both browser
//! sessions and verified operators through `seat_auth::require_seat_caller`.

use ryeos_ui::test_support as test_state;
use test_state::{build_test_state, build_test_state_with_live_bundles, local_operator_context};

use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn verified_operator_passes_projects_read_gate() {
    let (_tmp, _state_owner, state) = build_test_state();
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);

    let listed = ryeos_ui::handlers::ui_projects::handle_projects_list(
        json!(null),
        operator_ctx,
        Arc::new(state),
    )
    .await
    .expect("verified operator should pass the projects read gate");

    assert_eq!(
        listed["version"],
        ryeos_ui::handlers::ui_projects::PROJECTS_VERSION
    );
    assert!(listed["projects"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_non_operator_seat_cannot_launch_into_a_project_root() {
    let (_tmp, _state_owner, state) = build_test_state();
    let project = tempfile::TempDir::new().expect("project");
    let principal = test_state::test_member_principal();
    // Even a project already recorded in the principal's own registry is not
    // authority for a non-operator seat.
    let state = Arc::new(state);
    test_state::add_fixture_project(&state, project.path()).await;

    let refused = ryeos_ui::handlers::ui_launch_mint::handle(
        ryeos_ui::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: "config:ryeos/ui/presentation".into(),
            project_path: Some(project.path().display().to_string()),
            user_principal_id: Some(principal.clone()),
            scopes: None,
        },
        ryeos_app::handler_context::HandlerContext::new(principal, vec!["*".into()], true),
        state.clone(),
    )
    .await;
    let error = match refused {
        Ok(_) => panic!("a non-operator seat must not launch into a project root"),
        Err(error) => error,
    };
    match ryeos_app::handler_error::extract_handler_error(&error) {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, status, .. }) => {
            assert_eq!(code, "project_seat_operator_only");
            assert_eq!(status, 403);
        }
        other => panic!("expected the typed operator-only refusal, got {other:?}: {error:#}"),
    }
    let ui = ryeos_ui::state::get_ui_state(&state).unwrap();
    assert!(
        ui.browser_sessions.session_ids().is_empty(),
        "a refused launch mints nothing"
    );
}

#[tokio::test]
async fn request_project_path_does_not_create_project_authority() {
    let (_tmp, _state_owner, state) = build_test_state();
    let requested = tempfile::TempDir::new().expect("request project");
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);

    let listed = ryeos_ui::handlers::ui_projects::handle_projects_list(
        json!({"project_path": requested.path()}),
        operator_ctx,
        Arc::new(state),
    )
    .await
    .expect("verified operator should pass the projects read gate");

    assert!(
        listed["projects"].as_array().unwrap().is_empty(),
        "request parameters cannot synthesize a current project"
    );
}

#[tokio::test]
#[ignore = "requires populated handler binaries, current signed project-open affordance and development publisher key"]
async fn opening_another_project_admits_an_independent_surface_without_replacing_the_seat() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let state = Arc::new(state);
    let (session_id, ctx, producer, coordinate) =
        test_state::live_shipped_presentation(&state).await;
    let ui = ryeos_ui::state::get_ui_state(&state).unwrap();
    let session = ui.browser_sessions.get_session(&session_id).unwrap();
    let second = tempfile::TempDir::new().expect("second project");
    // The seat is the operator's, so it reads the operator's own registry;
    // the fixture seeds it directly.
    let local_id = test_state::add_fixture_project(&state, second.path()).await;
    let local_id = local_id.as_str();
    let membership = &session.presentations[&producer.presentation_id];
    let origin = ryeos_client_base::ids::RyeosViewInstanceKey::shared_dialog(
        &ryeos_client_base::ids::PresentationId::try_new(producer.presentation_id.clone()).unwrap(),
        "projects",
    )
    .unwrap();
    let body_limit = |service_ref: &str| {
        state
            .node_config
            .routes
            .iter()
            .find(|route| route.response.source.as_deref() == Some(service_ref))
            .unwrap()
            .limits
            .body_bytes_max
    };
    let maximum = body_limit(ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR.service_ref);
    let mut prepared: ryeos_client_base::ui::admission_operation::UiPreparedPresentationOperation =
        serde_json::from_value(json!({
            "schema": 2, "prepared_engine_seq": 0,
            "operation_id": "00000000-0000-4000-8000-000000000000",
            "producer": producer,
            "root_binding": membership.root_coordinate,
            "request_bounds": {
                "max_request_bytes": maximum, "max_input_bytes": maximum,
                "max_seat_append_bytes": body_limit(
                    ryeos_ui::handlers::ui_seat::APPEND_DESCRIPTOR.service_ref),
            },
            "body": {
                "kind": "admission", "purpose": "open_surface",
                "surface_open_target": {
                    "selection": {"kind": "authored", "surface_ref": "surface:ryeos/ui/project"},
                    "placement": {"kind": "new_surface"},
                },
                "particular_selection": null,
                "invocation_origin": origin,
                "request": {
                    "binding_attachment_id": coordinate.binding_attachment_id,
                    "binding_generation": coordinate.binding_generation,
                    "binding_digest": coordinate.binding_digest,
                    "coordinate": {"kind": "affordance",
                        "view_ref": "view:ryeos/projects/list", "affordance_id": "open-project"},
                    "payload": {"kind": "selection", "record": {
                        "project_key": local_id, "surface_ref": "surface:ryeos/ui/project",
                    }},
                },
                "success_notice": null,
            },
        }))
        .unwrap();
    prepared.assign_identity().unwrap();
    let request_id = prepared.operation_id.clone();
    let request = json!({
        "presentation_operation_id": request_id,
        "producer": producer,
        "binding": prepared.admission().unwrap().request,
    });
    let events = json!([{
        "engine_seq": 0, "event_type": "seat.presentation_operation.prepared",
        "payload": prepared,
    }]);
    let payload_digest = ryeos_client_base::ui::seat_payload_digest(&events).unwrap();
    let operation_id = ryeos_client_base::ui::admission_operation::UiSeatAppendIdentity {
        presentation_id: producer.presentation_id.clone(),
        chain_root_id: producer.thread_id.clone(),
        thread_id: producer.thread_id.clone(),
        producer_incarnation: producer.producer_incarnation.clone(),
        first_engine_seq: 0,
        last_engine_seq: 0,
        event_count: 1,
        payload_digest: payload_digest.clone(),
    }
    .derive_identity()
    .unwrap();
    ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_seat::APPEND_DESCRIPTOR,
        json!({
            "presentation_id": producer.presentation_id, "thread_id": producer.thread_id,
            "producer_incarnation": producer.producer_incarnation, "operation_id": operation_id,
            "first_engine_seq": 0, "last_engine_seq": 0, "event_count": 1,
            "payload_digest": payload_digest, "events": events,
        }),
        ctx.clone(),
        state.clone(),
    )
    .await
    .expect("acknowledge real prepared operation before admission");
    let opened = ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR,
        request.clone(),
        ctx.clone(),
        state.clone(),
    )
    .await
    .expect("open explicitly selected Surface on registered second project");
    let transition = &opened["result"]["ui_transition"];
    assert_eq!(transition["kind"], "open_surface");
    assert_eq!(transition["presentation_id"], producer.presentation_id);
    let attachment_id = transition["attachment"]["binding_attachment_id"]
        .as_str()
        .unwrap();
    let retained = ui.browser_sessions.get_session(&session_id).unwrap();
    let successor = retained.attachments.get(attachment_id).unwrap();
    assert_eq!(successor.registered_project_id.as_deref(), Some(local_id));
    assert_eq!(
        successor.project_query_identity.as_deref(),
        Some(second.path().canonicalize().unwrap().to_str().unwrap())
    );
    assert!(
        retained
            .attachments
            .contains_key(&coordinate.binding_attachment_id)
    );
    let membership = &retained.presentations[&producer.presentation_id];
    assert_eq!(
        membership.thread_id.as_deref(),
        Some(producer.thread_id.as_str())
    );
    assert_eq!(membership.surfaces.len(), 2);
    assert_eq!(
        state
            .state_store
            .get_thread(&producer.thread_id)
            .unwrap()
            .unwrap()
            .status,
        "running"
    );
    let retried = ryeos_app::state::test_support::call_service(
        &ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR,
        request,
        ctx,
        state.clone(),
    )
    .await
    .expect("exact creation retry");
    assert_eq!(
        retried["result"]["ui_transition"]["surface"],
        transition["surface"]
    );
    assert_eq!(
        retried["result"]["ui_transition"]["attachment"],
        transition["attachment"]
    );
}

#[tokio::test]
async fn project_open_refuses_the_predecessor_request_shape() {
    let (_tmp, _state_owner, state) = build_test_state();
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);
    let error = ryeos_ui::handlers::ui_projects::handle_projects_open(
        json!({"project_key":"pid:v1:alice/example/0123456789abcdef0123456789abcdef","surface_ref":"surface:ryeos/ui/base"}),
        operator_ctx.clone(),
        Arc::new(state.clone()),
    )
    .await
    .expect_err("surface_ref is not part of the opening request");
    assert!(format!("{error:#}").contains("unknown field"), "{error:#}");
    let error = ryeos_ui::handlers::ui_projects::handle_projects_open(
        json!({
            "project_key":"pid:v1:alice/example/0123456789abcdef0123456789abcdef",
            "selection":{"kind":"authored","surface_ref":"surface:ryeos/ui/base"},
            "placement":{"kind":"new_surface"},
            "creation_request_id":"00000000-0000-4000-8000-000000000003",
        }),
        operator_ctx,
        Arc::new(state),
    )
    .await
    .expect_err("an operator is not a browser presentation association");
    assert!(
        format!("{error:#}").contains("compiled browser UI dispatch required"),
        "{error:#}"
    );
}

/// The local operator's project registry is the node's own: it lands under
/// the app root the daemon serves (`config.app_root`), never under a root
/// looked up from the process environment or the user's data directory,
/// which for a host-service daemon is the user's default app root.
#[tokio::test]
async fn the_operators_project_registry_lands_under_the_nodes_own_app_root() {
    let (_tmp, _state_owner, state) = build_test_state();
    let app_root = state.config.app_root.clone();
    let project = tempfile::tempdir().expect("project directory");
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);
    test_state::register_operator_checkout(&state, project.path(), "app-root-pin");
    let state = Arc::new(state);

    let added = ryeos_ui::handlers::ui_projects::handle_projects_add(
        json!({ "root": project.path().display().to_string(), "name": "app-root-pin" }),
        operator_ctx.clone(),
        state.clone(),
    )
    .await
    .expect("the operator adds a project");
    assert_eq!(added["created"], true);

    let registry = app_root.join(".ryeos/config/projects.yaml");
    let text = std::fs::read_to_string(&registry)
        .unwrap_or_else(|error| panic!("{} was not written: {error}", registry.display()));
    assert!(text.contains("app-root-pin"), "{text}");

    let listed =
        ryeos_ui::handlers::ui_projects::handle_projects_list(json!(null), operator_ctx, state)
            .await
            .expect("list projects");
    assert_eq!(listed["projects"].as_array().unwrap().len(), 1, "{listed}");
}

#[tokio::test]
async fn projects_add_refuses_roots_that_expose_the_node_app_root() {
    let (_tmp, _state_owner, state) = build_test_state();
    let app_root = state.config.app_root.canonicalize().expect("app root");
    let parent = app_root.parent().expect("app root has a parent").to_owned();
    let inside = app_root.join("inside-project");
    std::fs::create_dir_all(&inside).expect("create directory inside the app root");
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);
    let state = Arc::new(state);

    for (root, rule) in [
        ("/".to_string(), "is the filesystem root"),
        (app_root.display().to_string(), "contains the node app root"),
        (parent.display().to_string(), "contains the node app root"),
        (inside.display().to_string(), "is inside the node app root"),
    ] {
        let err = ryeos_ui::handlers::ui_projects::handle_projects_add(
            json!({ "root": root }),
            operator_ctx.clone(),
            state.clone(),
        )
        .await
        .expect_err("a node-internal project root must be refused");
        assert!(err.to_string().contains(rule), "{root}: {err}");
    }

    let listed =
        ryeos_ui::handlers::ui_projects::handle_projects_list(json!(null), operator_ctx, state)
            .await
            .expect("list projects");
    assert!(listed["projects"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn file_handlers_refuse_a_project_root_that_exposes_the_node_app_root() {
    let (_tmp, _state_owner, state) = build_test_state();
    let app_root = state.config.app_root.canonicalize().expect("app root");
    let parent = app_root.parent().expect("app root has a parent").to_owned();
    let operator_ctx = local_operator_context(&state, vec!["*".into()]);
    let state = Arc::new(state);

    for root in [app_root, parent, "/".into()] {
        let project_path = root.display().to_string();
        let listed = ryeos_ui::handlers::ui_files::handle_files_list(
            json!({ "root": "project", "project_path": project_path }),
            operator_ctx.clone(),
            state.clone(),
        )
        .await
        .expect_err("files/list must refuse");
        let tree = ryeos_ui::handlers::ui_files::handle_files_tree(
            json!({ "root": "project", "project_path": project_path }),
            operator_ctx.clone(),
            state.clone(),
        )
        .await
        .expect_err("files/tree must refuse");
        let read = ryeos_ui::handlers::ui_files::handle_files_read(
            json!({ "root": "project", "path": "any", "project_path": project_path }),
            operator_ctx.clone(),
            state.clone(),
        )
        .await
        .expect_err("files/read must refuse");
        for err in [listed, tree, read] {
            assert!(
                err.to_string().contains("node app root")
                    || err.to_string().contains("filesystem root"),
                "{project_path}: {err}"
            );
        }
    }
}

/// Seed a project at `root` into the hosted registry of the identity `key` acts for, the
/// registry a seat bound to `key` reads.
async fn seed_hosted_project(
    state: &ryeos_app::state::AppState,
    key: &str,
    root: &std::path::Path,
) -> String {
    let resolver = ryeos_app::principal::HostedPrincipalResolver::for_app_root(
        &state.config.app_root,
        &state.engine.trust_store,
    );
    let store = ryeos_app::principal::PrincipalStore::locked_with(&resolver, key)
        .await
        .expect("the member's hosted registry");
    let mut projects: ryeos_ui::handlers::ui_projects::ProjectsFile = store
        .load_yaml(&store.paths().projects_config())
        .expect("the member's projects");
    let canonical = root.canonicalize().unwrap();
    std::fs::create_dir_all(canonical.join(".ryeos")).expect("the checkout's .ryeos");
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        "name: member\n",
    )
    .expect("declare the project name");
    let owner = state
        .engine
        .trust_store
        .owner_for(key.strip_prefix("fp:").unwrap_or(key))
        .expect("the key's identity")
        .principal;
    let identity = ryeos_state::project_identity::ProjectIdentity::new(
        owner,
        "member".parse().expect("a name"),
    );
    let outcome =
        ryeos_node::project_registry::register(&ryeos_node::project_registry::RegistrationChange {
            app_root: &state.config.app_root,
            node: &state.identity,
            request_digest: &"0".repeat(64),
            path: &canonical,
            identity: &identity,
        })
        .expect("register the checkout");
    let project_key = format!(
        "{identity}/{}",
        outcome.checkout_id.expect("the checkout's id")
    );
    projects
        .projects
        .push(ryeos_ui::handlers::ui_projects::ProjectEntry {
            project_key: project_key.clone(),
            name: "Member".into(),
            root: root.canonicalize().unwrap().display().to_string(),
            added_at: lillux::time::iso8601_now(),
            tags: vec![],
        });
    store
        .write_yaml(&store.paths().projects_config(), &projects)
        .expect("write the member's projects");
    project_key
}

/// A second identity's seat that forgets the first identity's project gets
/// exactly the answer a project registered to no one gets, and the first
/// identity still has it; the same seat forgets a project of its own.
#[tokio::test]
async fn another_identitys_seat_forgets_none_of_its_projects() {
    let (_tmp, _state_owner, state) = build_test_state();
    let alpha_checkout = tempfile::TempDir::new().expect("A's checkout");
    let beta_checkout = tempfile::TempDir::new().expect("B's checkout");
    let alpha = local_operator_context(&state, vec!["*".into()]).fingerprint;
    let beta = test_state::test_member_principal();
    let alpha_id = test_state::add_fixture_project(&state, alpha_checkout.path()).await;
    let beta_id = seed_hosted_project(&state, &beta, beta_checkout.path()).await;
    // B's seat is bound to A's own checkout: the path is no authority over
    // A's registration.
    let beta_seat = crate::ui_two_principal_reads::seat_on(&state, &beta, alpha_checkout.path());
    let state = Arc::new(state);
    let forget_project = |seat: Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
                          local_id: &str| {
        crate::ui_two_principal_reads::call_service(
            &ryeos_ui::handlers::ui_projects::RYEOS_UI_PROJECTS_FORGET_DESCRIPTOR,
            &state,
            seat,
            json!({"project_key": local_id}),
        )
    };
    let alpha_root = alpha_checkout
        .path()
        .canonicalize()
        .unwrap()
        .display()
        .to_string();
    assert_ne!(alpha, beta, "two identities");

    let foreign = forget_project(beta_seat.clone(), &alpha_id)
        .await
        .expect("a foreign id is answered");
    let missing = forget_project(
        beta_seat.clone(),
        "pid:v1:alice/none/00000000000000000000000000000000",
    )
    .await
    .expect("an unregistered id is answered");
    assert_eq!(
        serde_json::to_vec(&foreign).unwrap(),
        serde_json::to_vec(&missing).unwrap(),
        "A's project answers B exactly as a project registered to no one"
    );
    assert_eq!(foreign, json!({"removed": 0}));
    assert!(
        test_state::seat_registered_roots(&state)
            .await
            .contains(&alpha_root),
        "A still lists its project"
    );

    let own = forget_project(beta_seat, &beta_id)
        .await
        .expect("B forgets its own project");
    assert_eq!(own["removed"], 1, "B's own project is forgotten: {own}");
}
