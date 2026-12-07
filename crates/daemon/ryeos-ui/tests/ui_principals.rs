// Tests for principal-aware RyeOS UI user-space storage.

use ryeos_ui::test_support as test_state;
use test_state::{build_test_state, build_test_state_with_live_bundles, launch_context};

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_ui::state::get_ui_state;
use serde_json::json;
use std::sync::Arc;

/// Whether `error` is the typed refusal of a config value outside its closed
/// set: status 400, the code `ui_config_value_invalid`, and a body naming the
/// field, the value sent and the words allowed.
fn config_refusal(error: &anyhow::Error, field: &str, value: &str) -> bool {
    let Some(HandlerError::Structured { code, status, body }) = extract_handler_error(error) else {
        return false;
    };
    code == "ui_config_value_invalid"
        && status == 400
        && body["code"] == "ui_config_value_invalid"
        && body["field"] == field
        && body["value"] == value
        && body["allowed"]
            .as_array()
            .is_some_and(|allowed| !allowed.is_empty())
}

/// Where a key's per-person UI config lives: under the owner principal the
/// node resolves for the key, never under the key's own fingerprint.
fn principal_config_file(
    app_root: &std::path::Path,
    state: &ryeos_app::state::AppState,
    principal: &str,
) -> std::path::PathBuf {
    let owner = state
        .engine
        .trust_store
        .owner_for(principal)
        .expect("the key resolves to an owner")
        .principal;
    app_root
        .join(".ryeos/principals")
        .join(owner.storage_component())
        .join("space/.ryeos/config/ryeos-ui.yaml")
}

/// A launch whose compiled binding is owned by `user_principal_id`: the
/// durable principal its user-space store is keyed by.
fn principal_launch_context(user_principal_id: String) -> ryeos_ui::browser_session::LaunchContext {
    let mut context = launch_context(
        "surface:ryeos/ui/base",
        None,
        ryeos_ui::compiled_binding::EffectiveUiPosture::Interactive,
        Some(user_principal_id.clone()),
    );
    Arc::make_mut(&mut context.compiled_binding)
        .binding
        .principal_id = user_principal_id;
    context
}

/// A minted, activated session for `principal`: its `session:` context and
/// the launch attachment its UI services are dispatched under.
fn session_context(
    state: &ryeos_app::state::AppState,
    principal: &str,
) -> (
    HandlerContext,
    Arc<ryeos_ui::browser_session::AdmittedBindingAttachment>,
) {
    let (session_id, token) =
        test_state::mint_launch(state, principal_launch_context(principal.to_string()));
    assert_eq!(
        get_ui_state(state)
            .unwrap()
            .browser_sessions
            .consume_launch_token(&token),
        Some(session_id.clone())
    );
    let session = get_ui_state(state)
        .unwrap()
        .browser_sessions
        .get_session(&session_id)
        .expect("live browser session");
    let attachment = session
        .attachments
        .get(&session.root_attachment_id)
        .expect("launch attachment")
        .clone();
    (
        HandlerContext::new(
            format!("session:{session_id}"),
            vec!["ui.read".into()],
            false,
        ),
        attachment,
    )
}

#[tokio::test]
async fn ryeos_config_is_isolated_by_durable_user_principal() {
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal_a = format!("fp:{}", "aa".repeat(32));
    let principal_b = format!("fp:{}", "bb".repeat(32));

    let (ctx_a, attachment_a) = session_context(&state, &principal_a);
    let updated = ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment_a.clone(),
        ryeos_ui::handlers::ui_projects::handle_config_update(
            json!({ "theme": "theme:ryeos/gruvbox" }),
            ctx_a.clone(),
            Arc::new(state.clone()),
        ),
    )
    .await
    .expect("principal A should update config");
    assert_eq!(updated["theme"], "theme:ryeos/gruvbox");

    let loaded_a = ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment_a,
        ryeos_ui::handlers::ui_projects::handle_config_get(
            json!(null),
            ctx_a,
            Arc::new(state.clone()),
        ),
    )
    .await
    .expect("principal A should read updated config");
    assert_eq!(loaded_a["theme"], "theme:ryeos/gruvbox");

    let (ctx_b, attachment_b) = session_context(&state, &principal_b);
    let loaded_b = ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment_b,
        ryeos_ui::handlers::ui_projects::handle_config_get(
            json!(null),
            ctx_b,
            Arc::new(state.clone()),
        ),
    )
    .await
    .expect("principal B should read default config");
    assert_eq!(loaded_b["theme"], "system");

    assert!(principal_config_file(tmp.path(), &state, &principal_a).is_file());
}

#[tokio::test]
async fn a_stored_light_or_dark_theme_reads_as_system_and_can_be_replaced() {
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal = format!("fp:{}", "dd".repeat(32));
    let (ctx, attachment) = session_context(&state, &principal);
    let call = |params: serde_json::Value, update: bool| {
        let (ctx, attachment, state) = (ctx.clone(), attachment.clone(), Arc::new(state.clone()));
        async move {
            if update {
                ryeos_ui::seat_auth::with_compiled_ui_attachment(
                    attachment,
                    ryeos_ui::handlers::ui_projects::handle_config_update(params, ctx, state),
                )
                .await
            } else {
                ryeos_ui::seat_auth::with_compiled_ui_attachment(
                    attachment,
                    ryeos_ui::handlers::ui_projects::handle_config_get(params, ctx, state),
                )
                .await
            }
        }
    };
    call(json!({ "theme": "theme:ryeos/gruvbox" }), true)
        .await
        .expect("writes the config file");
    let file = principal_config_file(tmp.path(), &state, &principal);
    let text = std::fs::read_to_string(&file).expect("config file");
    std::fs::write(
        &file,
        text.replace("theme: theme:ryeos/gruvbox", "theme: dark"),
    )
    .expect("rewrite");

    // The whole config still reads; only the theme is treated as unset.
    let loaded = call(json!(null), false).await.expect("config still reads");
    assert_eq!(loaded["theme"], "system");
    assert_eq!(loaded["landing_view"], "projects");
    // And a config update still works and writes a valid theme back.
    let updated = call(json!({ "theme": "theme:ryeos/paper" }), true)
        .await
        .expect("update works over the stale theme");
    assert_eq!(updated["theme"], "theme:ryeos/paper");
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("theme: theme:ryeos/paper")
    );
}

#[tokio::test]
async fn a_theme_that_is_not_installed_is_refused_and_a_stored_one_reads_as_system() {
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal = format!("fp:{}", "ee".repeat(32));
    let (ctx, attachment) = session_context(&state, &principal);
    let update = |theme: &str| {
        ryeos_ui::seat_auth::with_compiled_ui_attachment(
            attachment.clone(),
            ryeos_ui::handlers::ui_projects::handle_config_update(
                json!({ "theme": theme }),
                ctx.clone(),
                Arc::new(state.clone()),
            ),
        )
    };
    // The earlier palette ids and refs to themes nobody installed are refused.
    for refused in ["gruvbox", "night", "theme:ryeos/neon", "neon"] {
        let error = update(refused).await.expect_err(refused);
        assert!(
            config_refusal(&error, "theme", refused),
            "{refused}: {error:#}"
        );
    }
    update("theme:ryeos/night").await.expect("installed theme");

    // A well-formed ref to a theme that is later uninstalled reads as system.
    let file = principal_config_file(tmp.path(), &state, &principal);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        text.replace("theme: theme:ryeos/night", "theme: theme:ryeos/gone"),
    )
    .unwrap();
    let loaded = ryeos_ui::seat_auth::with_compiled_ui_attachment(
        attachment,
        ryeos_ui::handlers::ui_projects::handle_config_get(json!(null), ctx, Arc::new(state)),
    )
    .await
    .expect("config reads");
    assert_eq!(loaded["theme"], "system");
}

#[tokio::test]
async fn density_and_text_size_are_each_principals_own_and_closed() {
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal_a = format!("fp:{}", "a1".repeat(32));
    let principal_b = format!("fp:{}", "b2".repeat(32));
    let call = |principal: &str, params: serde_json::Value, update: bool| {
        let (ctx, attachment) = session_context(&state, principal);
        let state = Arc::new(state.clone());
        async move {
            if update {
                ryeos_ui::seat_auth::with_compiled_ui_attachment(
                    attachment,
                    ryeos_ui::handlers::ui_projects::handle_config_update(params, ctx, state),
                )
                .await
            } else {
                ryeos_ui::seat_auth::with_compiled_ui_attachment(
                    attachment,
                    ryeos_ui::handlers::ui_projects::handle_config_get(params, ctx, state),
                )
                .await
            }
        }
    };

    // A new principal reads the defaults.
    let fresh = call(&principal_a, json!(null), false).await.expect("reads");
    assert_eq!(fresh["density"], "roomy");
    assert_eq!(fresh["text_size"], "default");

    // The update stores both, and only for this principal.
    let updated = call(
        &principal_a,
        json!({ "density": "compact", "text_size": "large" }),
        true,
    )
    .await
    .expect("stores both");
    assert_eq!(updated["density"], "compact");
    assert_eq!(updated["text_size"], "large");
    let other = call(&principal_b, json!(null), false).await.expect("reads");
    assert_eq!(other["density"], "roomy");
    assert_eq!(other["text_size"], "default");
    assert!(
        !principal_config_file(tmp.path(), &state, &principal_b).exists(),
        "reading wrote nothing for the other principal"
    );

    // The Appearance choices mark the stored value, one row per closed word.
    let loaded = call(&principal_a, json!(null), false).await.expect("reads");
    let current = |key: &str| -> Vec<String> {
        loaded[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} is a list"))
            .iter()
            .filter(|row| row["current"] == true)
            .map(|row| row["value"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(current("appearance_density_choices"), ["compact"]);
    assert_eq!(current("appearance_text_size_choices"), ["large"]);
    assert_eq!(current("appearance_theme_choices"), ["system"]);
    assert_eq!(
        loaded["appearance_density_choices"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        loaded["appearance_text_size_choices"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // A word outside either closed set is refused and nothing is written.
    let file = principal_config_file(tmp.path(), &state, &principal_a);
    let before = std::fs::read_to_string(&file).expect("config file");
    for (key, word) in [
        ("density", "cosy"),
        ("density", "Compact"),
        ("text_size", "huge"),
        ("text_size", ""),
    ] {
        let error = call(&principal_a, json!({ key: word }), true)
            .await
            .expect_err(word);
        assert!(config_refusal(&error, key, word), "{key}={word}: {error:#}");
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);

    // A file written before the fields existed reads as the defaults, and a
    // stored word outside the set reads as the default too.
    let without: String = before
        .lines()
        .filter(|line| !line.starts_with("density:") && !line.starts_with("text_size:"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&file, without).unwrap();
    let old = call(&principal_a, json!(null), false).await.expect("reads");
    assert_eq!(
        (old["density"].as_str(), old["text_size"].as_str()),
        (Some("roomy"), Some("default"))
    );
    std::fs::write(&file, before.replace("density: compact", "density: dense")).unwrap();
    let stale = call(&principal_a, json!(null), false).await.expect("reads");
    assert_eq!(stale["density"], "roomy");
    assert_eq!(stale["text_size"], "large");
}

#[tokio::test]
async fn config_get_grants_the_session_the_ground_pictures_of_its_active_themes() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal = format!("fp:{}", "ff".repeat(32));
    let (ctx, attachment) = session_context(&state, &principal);
    let session_id = ctx.fingerprint.strip_prefix("session:").unwrap().to_owned();
    let loaded = test_state::with_dispatched_session(
        &state,
        &session_id,
        attachment,
        ryeos_ui::handlers::ui_projects::handle_config_get(
            json!(null),
            ctx,
            Arc::new(state.clone()),
        ),
    )
    .await
    .expect("config reads");

    // Stored `system`: the dark and the light theme may be drawn.
    assert_eq!(loaded["theme"], "system");
    let catalogue = &loaded["theme_catalogue"];
    let themes = catalogue["themes"].as_array().expect("themes");
    let refs: Vec<&str> = themes.iter().map(|t| t["ref"].as_str().unwrap()).collect();
    assert_eq!(
        refs,
        [
            "theme:ryeos/gruvbox",
            "theme:ryeos/night",
            "theme:ryeos/paper"
        ]
    );
    assert_eq!(catalogue["system"]["dark"], "theme:ryeos/night");

    // What a seat, or any other principal, receives: the service item's own
    // principal tier (a seat read is principal-tier even for the operator),
    // then the node's seat-read entry, which keeps the item's tier whole.
    let root = ryeos_engine::test_support::workspace_root();
    let item: serde_json::Value = serde_yaml::from_str(
        &std::fs::read_to_string(
            root.join("bundles/ryeos-ui/.ryeos/services/ui/ryeos-ui/config/get.yaml"),
        )
        .unwrap(),
    )
    .unwrap();
    let tier = ryeos_node_runtime::disclosure::ServiceDisclosure::parse(&item["disclosure"])
        .expect("config/get declares its disclosure");
    let shaped = ryeos_node_runtime::disclosure::shape_result(
        ryeos_node_runtime::disclosure::DisclosureClass::Principal,
        Some(&tier),
        loaded.clone(),
        tier.bounds(),
    )
    .expect("a principal reads its config");
    assert_eq!(
        shaped["theme_catalogue"], loaded["theme_catalogue"],
        "the shaped read keeps the theme catalogue"
    );
    // Every profile that lists config/get as a seat read keeps the item's
    // tier whole, so no profile can drop the catalogue unseen.
    let mut profiles: Vec<_> = std::fs::read_dir(root.join("bundles/.ryeos/node/init/profiles"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    profiles.sort();
    let mut listing = 0;
    for path in &profiles {
        let body: serde_json::Value =
            serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let Some(entry) = body["policies"]["read_disclosure"]["reads"]
            .as_array()
            .and_then(|reads| {
                reads
                    .iter()
                    .find(|entry| entry["target"] == "service:ui/ryeos-ui/config/get")
            })
        else {
            continue;
        };
        listing += 1;
        assert!(
            entry.get("keep").is_none(),
            "{}'s seat-read entry for config/get keeps the item's tier whole: {entry}",
            path.display()
        );
    }
    assert!(listing > 0, "some profile lists config/get as a seat read");
    let session = get_ui_state(&state)
        .unwrap()
        .browser_sessions
        .get_session(&session_id)
        .unwrap();
    // The source tree's bundle has no populated picture manifest, so its
    // grounds read as `unavailable` here; a populated bundle grants the hash.
    // Either way an active theme carries an entry for the Surface and the
    // session holds exactly the hashes it was handed.
    let mut handed = 0;
    for theme in themes {
        let ground = &theme["surface_grounds"]["surface:ryeos/ui/lens"];
        if theme["ref"] == "theme:ryeos/gruvbox" {
            assert!(ground.is_null(), "an inactive theme carries no ground");
            continue;
        }
        if let Some(hash) = ground["picture"]["sha256"].as_str() {
            assert_eq!(ground["picture"]["media_type"], "image/webp");
            assert!(session.art_grants.contains(hash));
            handed += 1;
        } else {
            assert_eq!(ground["picture_state"], "unavailable");
            assert!(ground["picture"].is_null());
        }
    }
    assert_eq!(session.art_grants.is_empty(), handed == 0);

    // Another session was granted nothing.
    let (other_ctx, other_attachment) = session_context(&state, &principal);
    let other_id = other_ctx
        .fingerprint
        .strip_prefix("session:")
        .unwrap()
        .to_owned();
    let other = get_ui_state(&state)
        .unwrap()
        .browser_sessions
        .get_session(&other_id)
        .unwrap();
    assert!(other.art_grants.is_empty());
    drop(other_attachment);
}

/// An act that grants something to the session derives the grant from signed
/// data and the caller's own subjects, never from a request field: a hash
/// named in the request is not granted.
#[tokio::test]
async fn config_get_ignores_a_request_field_that_names_a_picture_to_grant() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) = build_test_state_with_live_bundles();
    let principal = format!("fp:{}", "ee".repeat(32));
    let (ctx, attachment) = session_context(&state, &principal);
    let session_id = ctx.fingerprint.strip_prefix("session:").unwrap().to_owned();
    let asked = "ab".repeat(32);
    test_state::with_dispatched_session(
        &state,
        &session_id,
        attachment,
        ryeos_ui::handlers::ui_projects::handle_config_get(
            json!({
                "sha256": asked,
                "art": [asked],
                "grant_art": asked,
                "pictures": { "ground": asked }
            }),
            ctx,
            Arc::new(state.clone()),
        ),
    )
    .await
    .expect("config reads");
    let session = get_ui_state(&state)
        .unwrap()
        .browser_sessions
        .get_session(&session_id)
        .unwrap();
    assert!(!session.art_grants.contains(&asked));
}

#[tokio::test]
async fn ryeos_dimension_exposes_session_user_principal() {
    let (_tmp, _state_owner, state) = build_test_state();
    let principal = format!("fp:{}", "cc".repeat(32));
    let (ctx, attachment) = session_context(&state, &principal);

    let session_id = ctx
        .fingerprint
        .strip_prefix("session:")
        .expect("session context")
        .to_owned();
    let dimension = test_state::with_dispatched_session(
        &state,
        &session_id,
        attachment,
        ryeos_ui::handlers::ui_dimension::handle(json!(null), ctx, Arc::new(state.clone())),
    )
    .await
    .expect("ryeos-ui dimension should load");

    assert_eq!(dimension["session"]["user_principal_id"], principal);
    assert_eq!(dimension["session"]["surface_ref"], "surface:ryeos/ui/base");
}

#[tokio::test]
async fn launch_mint_rejects_invalid_user_principal_as_bad_request() {
    let (_tmp, _state_owner, state) = build_test_state();
    let req = ryeos_ui::handlers::ui_launch_mint::Request {
        ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.to_string(),
        root_ref: "surface:ryeos/ui/base".into(),
        project_path: None,
        user_principal_id: Some("session:not-a-principal".into()),
        scopes: None,
    };

    let err = ryeos_ui::handlers::ui_launch_mint::handle(
        req,
        HandlerContext::new("fp:local-trust".into(), vec!["*".into()], true),
        Arc::new(state),
    )
    .await
    .expect_err("invalid principal should fail before launch route rendering");

    let handler_error = extract_handler_error(&err).expect("should preserve typed handler error");
    assert!(matches!(handler_error, HandlerError::BadRequest(_)));
}

#[tokio::test]
async fn launch_mint_refuses_a_remote_node_key_whatever_its_scopes() {
    let (_tmp, _state_owner, state) = build_test_state();
    let principal = format!("fp:{}", "cd".repeat(32));
    let req = ryeos_ui::handlers::ui_launch_mint::Request {
        ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.to_string(),
        root_ref: "surface:ryeos/ui/base".into(),
        project_path: None,
        user_principal_id: Some(principal.clone()),
        scopes: None,
    };
    let context = HandlerContext::new_with_authority(
        principal,
        vec!["*".into()],
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode),
        Some("site:peer".into()),
    );

    let err = ryeos_ui::handlers::ui_launch_mint::handle(req, context, Arc::new(state))
        .await
        .expect_err("a peer node's key must not open a browser session");

    let handler_error = extract_handler_error(&err).expect("should preserve typed handler error");
    assert!(
        matches!(&handler_error, HandlerError::Forbidden(message) if message.contains("remote_node")),
        "{handler_error:?}"
    );
}

#[tokio::test]
async fn launch_mint_rejects_mismatched_user_principal() {
    let (_tmp, _state_owner, state) = build_test_state();
    let req = ryeos_ui::handlers::ui_launch_mint::Request {
        ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.to_string(),
        root_ref: "surface:ryeos/ui/base".into(),
        project_path: None,
        user_principal_id: Some(format!("fp:{}", "aa".repeat(32))),
        scopes: None,
    };

    let err = ryeos_ui::handlers::ui_launch_mint::handle(
        req,
        HandlerContext::new(format!("fp:{}", "bb".repeat(32)), vec!["*".into()], true),
        Arc::new(state),
    )
    .await
    .expect_err("caller must not bind launch to another durable principal");

    let handler_error = extract_handler_error(&err).expect("should preserve typed handler error");
    assert!(matches!(handler_error, HandlerError::Forbidden(_)));
}
