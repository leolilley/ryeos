use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use ryeos_api::handlers::authorize_client::{Request, handle};
use ryeos_app::handler_context::HandlerContext;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, NodeIdentity};
use serde_json::json;

#[test]
fn signed_command_selects_node_service_without_a_private_key_tool_bridge() {
    let core = ryeos_engine::test_support::core_bundle_root();
    let read = |relative: &str| -> serde_yaml::Value {
        serde_yaml::from_str(&std::fs::read_to_string(core.join(relative)).unwrap()).unwrap()
    };
    let command = read(".ryeos/node/commands/authorize-client.yaml");
    assert_eq!(
        command["dispatch"]["execute"].as_str(),
        Some("service:identity/authorize-client")
    );
    let service = read(".ryeos/services/identity/authorize-client.yaml");
    assert_eq!(service["availability"].as_str(), Some("both"));
    assert_eq!(service["state_access"].as_str(), Some("read_only_existing"));
    assert_eq!(service["record_thread"].as_bool(), Some(false));
    assert!(service.get("local_execute").is_none());
    assert!(
        !core
            .join(".ryeos/tools/ryeos/core/authorize-client.yaml")
            .exists()
    );
    assert!(
        ryeos_api::handlers::ALL
            .iter()
            .any(
                |descriptor| descriptor.service_ref == "service:identity/authorize-client"
                    && descriptor.availability
                        == ryeos_executor::executor::ServiceAvailability::Both
            )
    );
}

#[tokio::test]
async fn local_operator_merges_exact_scopes_without_changing_remote_identity() {
    let (_node, _state_owner, state) = test_state::build_test_state();
    // The operator passes on only what it holds: its own grant, as a node's
    // initialization writes it.
    test_state::operator_passes_on(&state);
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let client_dir = tempfile::tempdir().unwrap();
    let client = NodeIdentity::create(&client_dir.path().join("client.pem")).unwrap();
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(client.verifying_key().raw_bytes());
    let context = test_state::gated(
        &state,
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        "ryeos.execute.service.identity/authorize-client",
    );
    let request = |scopes: &str, merge: bool| -> Request {
        serde_json::from_value(json!({
            "public_key": public_key, "scopes": scopes,
            "origin_site_id": "site:source", "merge_scopes": merge,
        }))
        .unwrap()
    };
    let first = handle(
        request("ryeos.execute.service.health/status", false),
        context.clone(),
        state.clone(),
    )
    .await
    .unwrap();
    let merged = handle(
        request("ryeos.execute.tool.project/check", true),
        context.clone(),
        state.clone(),
    )
    .await
    .unwrap();
    assert_eq!(first["fingerprint"], merged["fingerprint"]);
    assert_eq!(merged["principal_class"], "remote_principal");
    assert_eq!(merged["previous_principal_class"], "remote_principal");
    assert_eq!(merged["origin_site_id"], "site:source");
    assert_eq!(merged["previous_origin_site_id"], "site:source");
    assert_eq!(merged["dropped_scopes"], json!([]));
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        client.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(grant.gate_scopes().len(), 2);
    assert!(
        grant
            .gate_scopes()
            .iter()
            .any(|scope| scope == "ryeos.execute.service.health/status")
    );
    assert!(
        grant
            .gate_scopes()
            .iter()
            .any(|scope| scope == "ryeos.execute.tool.project/check")
    );
    // No wildcard expansion or implicit class/origin conversion is permitted.
    for value in [
        json!({"public_key":public_key,"scopes":"*","origin_site_id":"site:source"}),
        json!({"public_key":public_key,"scopes":"ryeos.execute.tool.project/check","origin_site_id":"site:other"}),
        json!({"public_key":public_key,"scopes":"ryeos.execute.tool.project/check"}),
    ] {
        assert!(
            handle(
                serde_json::from_value(value).unwrap(),
                context.clone(),
                state.clone()
            )
            .await
            .is_err()
        );
    }
    let after = ryeos_node_runtime::identity::load_verified_authorized_key(
        client.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(after.source_file_hash, grant.source_file_hash);
    // This fixture deliberately puts identity/auth files outside the default
    // RuntimeRoot paths: the service must use its selected node authority.
    assert!(!state.config.runtime_root().node_signing_key_path().exists());
}

#[tokio::test]
async fn non_operator_callers_are_rejected_before_decoding_or_grant_access() {
    let (_node, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    for context in [
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".into()),
        ),
        HandlerContext::new_with_authority(
            "fp:not-the-operator".into(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            false,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
    ] {
        let request =
            serde_json::from_value(json!({"public_key":"not-base64","scopes":"*"})).unwrap();
        let error = handle(request, context, state.clone()).await.unwrap_err();
        assert!(format!("{error:#}").contains("configured local operator"));
        assert!(!format!("{error:#}").contains("invalid base64"));
    }
    for field in [
        "app_root",
        "node_signing_key_path",
        "authorized_keys_dir",
        "allow_wildcard",
    ] {
        let mut value = json!({"public_key":"key","scopes":"scope"});
        value[field] = json!("caller-owned");
        assert!(serde_json::from_value::<Request>(value).is_err());
    }
}

#[tokio::test]
async fn semantic_conversion_borrows_only_the_exact_standalone_lock() {
    let (_node, state_owner, state) = test_state::build_test_state();
    test_state::operator_passes_on(&state);
    let mut state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let client_dir = tempfile::tempdir().unwrap();
    let client = NodeIdentity::create(&client_dir.path().join("client.pem")).unwrap();
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(client.verifying_key().raw_bytes());
    let context = test_state::gated(
        &state,
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        "ryeos.execute.service.identity/authorize-client",
    );
    let request = |origin: &str, conversion: bool| -> Request {
        serde_json::from_value(json!({
            "public_key":public_key, "scopes":"ryeos.execute.service.health/status",
            "origin_site_id":origin, "allow_semantic_conversion":conversion,
        }))
        .unwrap()
    };
    handle(
        request("site:source", false),
        context.clone(),
        state.clone(),
    )
    .await
    .unwrap();
    assert!(
        handle(request("site:other", true), context.clone(), state.clone())
            .await
            .is_err()
    );

    let other = tempfile::tempdir().unwrap();
    let wrong_lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(other.path()),
    )
    .unwrap();
    let extensions = ryeos_app::extension_state::ExtensionState::new();
    extensions.insert(Arc::new(wrong_lock));
    Arc::get_mut(&mut state).unwrap().extensions = Arc::new(extensions);
    assert!(
        handle(request("site:other", true), context.clone(), state.clone())
            .await
            .is_err()
    );

    let lock_path = ryeos_node_runtime::state_lock::default_lock_path(&state.config.app_root);
    // The Store's owner already holds this exact lock, as standalone
    // dispatch does; a second acquisition would conflict with it.
    let lock = state_owner.standalone_lock();
    let extensions = ryeos_app::extension_state::ExtensionState::new();
    extensions.insert(lock.clone());
    Arc::get_mut(&mut state).unwrap().extensions = Arc::new(extensions);
    assert!(ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).is_err());
    let result = handle(request("site:other", true), context, state.clone())
        .await
        .unwrap();
    assert_eq!(result["previous_origin_site_id"], "site:source");
    assert_eq!(result["origin_site_id"], "site:other");
    assert!(ryeos_node_runtime::state_lock::StateLock::acquire(&lock_path).is_err());
}

#[tokio::test]
async fn authorize_client_refuses_to_rewrite_the_operator_grant() {
    let (_node, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let context = test_state::gated(
        &state,
        HandlerContext::new_with_authority(
            operator.principal_id(),
            vec!["*".into()],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        "ryeos.execute.service.identity/authorize-client",
    );
    let request: Request = serde_json::from_value(json!({
        "public_key": base64::engine::general_purpose::STANDARD
            .encode(operator.verifying_key().raw_bytes()),
        "scopes": "ryeos.execute.service.health/status",
    }))
    .unwrap();
    let error = handle(request, context, state).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("grant_is_operator"),
        "{error:#}"
    );
}

/// A grant is never narrowed to one request's arguments: the
/// `identity/authorize-client` service refuses a request that still asks for
/// `offline_bind`, even from the configured local operator, and writes no
/// grant.
#[tokio::test]
async fn the_authorize_client_service_refuses_offline_bind_and_writes_no_grant() {
    let (_node, _state_owner, state) = test_state::build_test_state();
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let client_dir = tempfile::tempdir().unwrap();
    let client = NodeIdentity::create(&client_dir.path().join("client.pem")).unwrap();
    // The operator's own signed request: authorize-client is a fresh act.
    let context = ryeos_api::test_support::signed_request_context(
        operator.principal_id(),
        vec!["*".into()],
        AuthorizedKeyPrincipalClass::LocalClient,
        b"authorize-client with offline_bind",
    );
    let params = json!({
        "public_key": base64::engine::general_purpose::STANDARD.encode(client.verifying_key().raw_bytes()),
        "scopes": "ryeos.offline.node.allow-restart",
        "origin_site_id": "site:source",
        "offline_bind": "[]",
    });
    let error = ryeos_api::test_support::call_endpoint(
        "identity.authorize-client",
        params,
        context,
        state.clone(),
    )
    .await
    .expect_err("offline_bind is not a field of the request");
    assert!(format!("{error:#}").contains("offline_bind"), "{error:#}");
    assert!(
        !state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", client.fingerprint()))
            .exists(),
        "no grant is written"
    );
}
