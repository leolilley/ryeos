//! Which UI keeps node authority is node policy, judged at every open.
//!
//! The node's `ui_program_authority` policy lists the publishers whose views
//! and Surfaces keep node authority. These tests run the real mint path over
//! this repository's signed bundles: the shipped ryeos-ui Surface opens at the
//! node tier under the shipped policy, and once a new policy no longer lists
//! its publisher, the next open of the same Surface compiles at the program
//! tier: it acts only through its own bundle's services, and each such act is
//! judged against the visitor's consent at dispatch. A listed publisher keeps
//! node authority only while its signer is active: retired, its UI opens at
//! the program tier; revoked, its UI does not open at all.

use std::sync::Arc;

use serde_json::{Value, json};

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_app::state::AppState;
use ryeos_engine::trust::{SignerStatus, TrustError};
use ryeos_ui::compiled_binding::{
    CompiledUiAffordance, CompiledUiBinding, REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE,
    REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT, REFUSAL_PROGRAM_SOURCE_OUTSIDE_CEILING,
};
use ryeos_ui::state::get_ui_state;
use ryeos_ui::test_support::{
    build_test_state_with_live_bundles, build_test_state_with_live_bundles_publisher_status,
    fixture_project_root, live_presentation_with_surface, live_shipped_presentation_in_project,
    operator_launch_context, set_program_authority,
};

/// A shipped Surface with an input route and a view that both reads its own
/// bundle's service and carries an executing affordance. The route and the
/// affordance target services another bundle ships.
const PROJECT_SURFACE: &str = "surface:ryeos/ui/project";
const HISTORY_VIEW: &str = "view:ryeos/threads/history";

/// The fingerprint of the key that signs the repository's bundles.
fn bundle_publisher() -> String {
    lillux::signature::compute_fingerprint(
        &ryeos_engine::test_support::dev_publisher_verifying_key(),
    )
}

/// The `ui_program_authority` section exactly as the shipped standard profile
/// carries it.
fn shipped_program_authority_body() -> Value {
    let path = ryeos_engine::test_support::workspace_root()
        .join("bundles/.ryeos/node/init/profiles/standard.yaml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let profile: Value = serde_yaml::from_str(&text).expect("parse standard profile");
    profile["policies"]["ui_program_authority"].clone()
}

/// The compiled binding of the Surface a session admitted.
fn binding_for(state: &AppState, session_id: &str, surface_ref: &str) -> CompiledUiBinding {
    let session = get_ui_state(state)
        .expect("UI state")
        .browser_sessions
        .get_session(session_id)
        .expect("live browser session");
    session
        .attachments
        .values()
        .map(|attachment| attachment.compiled_binding.binding.clone())
        .find(|binding| binding.surface.canonical_ref == surface_ref)
        .unwrap_or_else(|| panic!("no attachment of {surface_ref}"))
}

fn attenuation<'a>(binding: &'a CompiledUiBinding, coordinate: &str) -> Option<&'a str> {
    binding
        .attenuated
        .iter()
        .find(|entry| entry.coordinate == coordinate)
        .map(|entry| entry.reason.as_str())
}

fn program_refusals(binding: &CompiledUiBinding) -> Vec<&str> {
    binding
        .attenuated
        .iter()
        .map(|entry| entry.reason.as_str())
        .filter(|reason| {
            reason.starts_with(REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE)
                || reason.starts_with(REFUSAL_PROGRAM_SOURCE_OUTSIDE_CEILING)
        })
        .collect()
}

#[tokio::test]
async fn delisting_a_publisher_opens_its_ui_at_the_program_tier_on_the_next_open() {
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    let publisher = bundle_publisher();
    let shipped = shipped_program_authority_body();
    assert!(
        shipped["first_party_publishers"]
            .as_array()
            .expect("shipped publisher list")
            .iter()
            .any(|listed| listed.as_str() == Some(publisher.as_str())),
        "the shipped policy lists the bundles' publisher: {shipped}"
    );

    // Under the shipped policy the Surface and every view it composes keep
    // node authority: nothing is refused for being a program's.
    let (before, _, _, _) = live_presentation_with_surface(&state, PROJECT_SURFACE).await;
    let node_tier = binding_for(&state, &before, PROJECT_SURFACE);
    assert!(
        node_tier
            .surface
            .origins
            .iter()
            .all(|origin| origin.signer_fingerprint.as_deref() == Some(publisher.as_str())),
        "the shipped Surface is verified under the listed publisher: {:?}",
        node_tier.surface.origins
    );
    assert!(
        node_tier.node_ui_publishers.contains(&publisher),
        "{:?}",
        node_tier.node_ui_publishers
    );
    assert!(
        program_refusals(&node_tier).is_empty(),
        "{:?}",
        node_tier.attenuated
    );
    assert!(
        node_tier
            .sources
            .get(HISTORY_VIEW)
            .is_some_and(|sources| sources.contains_key("default")),
        "{:?}",
        node_tier.attenuated
    );

    // A new policy generation that no longer lists the publisher.
    let mut delisted = shipped.clone();
    delisted["first_party_publishers"] = Value::Array(Vec::new());
    set_program_authority(&mut state, &delisted);

    // The next open of the same Surface is judged against the current policy,
    // never the tier an earlier open compiled.
    let (after, _, _, _) = live_presentation_with_surface(&state, PROJECT_SURFACE).await;
    assert_ne!(before, after, "a fresh session");
    assert_project_surface_at_program_tier(&binding_for(&state, &after, PROJECT_SURFACE));
}

/// The shipped project Surface compiled at the program tier: no publisher
/// holds node authority, its input route and its view's cancel affordance,
/// which act through another bundle's services, are refused by name, and the
/// view still reads its own bundle's service.
fn assert_project_surface_at_program_tier(program_tier: &CompiledUiBinding) {
    assert!(
        program_tier.node_ui_publishers.is_empty(),
        "{:?}",
        program_tier.node_ui_publishers
    );
    assert!(
        program_tier.surface_route.is_none(),
        "a program's input route to another bundle's service is not bound"
    );
    assert!(
        attenuation(program_tier, "surface_route")
            .is_some_and(|reason| reason.starts_with(REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE)),
        "{:?}",
        program_tier.attenuated
    );
    let cancel = format!("affordance:{HISTORY_VIEW}:cancel");
    assert!(
        attenuation(program_tier, &cancel)
            .is_some_and(|reason| reason.starts_with(REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE)),
        "{:?}",
        program_tier.attenuated
    );
    assert!(
        !program_tier
            .affordances
            .get(HISTORY_VIEW)
            .is_some_and(|items| items.contains_key("cancel"))
    );
    // A program still reads its own bundle's services.
    assert!(
        program_tier
            .sources
            .get(HISTORY_VIEW)
            .is_some_and(|sources| sources.contains_key("default")),
        "{:?}",
        program_tier.attenuated
    );
}

#[tokio::test]
async fn retiring_a_listed_publisher_opens_its_ui_at_the_program_tier() {
    // The shipped policy still lists the publisher; the node's registry now
    // records its key as retired.
    let (_tmp, _owner, state) =
        build_test_state_with_live_bundles_publisher_status(SignerStatus::Retired);
    let publisher = bundle_publisher();
    assert!(
        !state.engine.signer_is_active(&publisher),
        "the registry records the bundles' publisher as retired"
    );

    let (session, _, _, _) = live_presentation_with_surface(&state, PROJECT_SURFACE).await;
    let binding = binding_for(&state, &session, PROJECT_SURFACE);
    // A retired key's items still verify under it: the Surface opens, signed
    // by the listed publisher, yet that publisher holds no node authority.
    assert!(
        binding
            .surface
            .origins
            .iter()
            .all(|origin| origin.signer_fingerprint.as_deref() == Some(publisher.as_str())),
        "{:?}",
        binding.surface.origins
    );
    assert_project_surface_at_program_tier(&binding);
}

#[tokio::test]
async fn revoking_a_listed_publisher_refuses_its_ui_at_resolution() {
    let (_tmp, _owner, state) =
        build_test_state_with_live_bundles_publisher_status(SignerStatus::Revoked);
    let publisher = bundle_publisher();
    let sessions_before = get_ui_state(&state)
        .expect("UI state")
        .browser_sessions
        .session_ids();

    let operator = operator_launch_context(&state);
    let principal = operator.fingerprint.clone();
    let error = ryeos_ui::handlers::ui_launch_mint::handle(
        ryeos_ui::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: PROJECT_SURFACE.into(),
            project_path: Some(fixture_project_root(&state).display().to_string()),
            user_principal_id: Some(principal),
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect_err("a Surface signed by a revoked publisher does not open");

    // The refusal is the engine's typed trust refusal for the revoked
    // signer, raised while the Surface resolves: no tier is judged at all.
    let revoked = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<TrustError>())
        .unwrap_or_else(|| panic!("expected a typed trust refusal, got: {error:#}"));
    assert_eq!(revoked.code(), "trust_signer_revoked", "{error:#}");
    assert!(
        matches!(revoked, TrustError::SignerRevoked { fingerprint, .. } if *fingerprint == publisher),
        "{revoked:?}"
    );
    assert!(
        format!("{error:#}").contains("trust_signer_revoked"),
        "{error:#}"
    );
    // Nothing was minted: no session, so no binding and no tier.
    assert_eq!(
        get_ui_state(&state)
            .expect("UI state")
            .browser_sessions
            .session_ids(),
        sessions_before
    );
}

/// The program bundle whose own act the consent test dispatches: the
/// repository's UI bundle, made a program by delisting its publisher.
const PROGRAM_BUNDLE: &str = "ryeos-ui";
const PROJECTS_VIEW: &str = "view:ryeos/projects/list";
const REGISTER_PROJECT: &str = "register-project";

/// The binding a session's root attachment was compiled to.
fn root_binding(state: &AppState, session_id: &str) -> CompiledUiBinding {
    let session = get_ui_state(state)
        .expect("UI state")
        .browser_sessions
        .get_session(session_id)
        .expect("live browser session");
    session.attachments[&session.root_attachment_id]
        .compiled_binding
        .binding
        .clone()
}

/// The typed refusal code of a handler error, when it carries one.
fn refusal_code(error: &anyhow::Error) -> Option<String> {
    match extract_handler_error(error) {
        Some(HandlerError::Structured { code, .. }) => Some(code),
        _ => None,
    }
}

/// Dispatch the projects view's registration affordance through the browser
/// session, as the browser does.
async fn dispatch_register(
    state: &Arc<AppState>,
    ctx: &HandlerContext,
    producer: &ryeos_client_base::ui::UiPresentationProducer,
    coordinate: &ryeos_ui::browser_session::BindingAttachmentCoordinate,
    folder: &std::path::Path,
) -> anyhow::Result<Value> {
    (ryeos_ui::handlers::ui_invocations_dispatch::DESCRIPTOR.handler)(
        json!({
            "producer": producer,
            "binding": {
                "binding_attachment_id": coordinate.binding_attachment_id,
                "binding_generation": coordinate.binding_generation,
                "binding_digest": coordinate.binding_digest,
                "coordinate": {
                    "kind": "affordance",
                    "view_ref": PROJECTS_VIEW,
                    "affordance_id": REGISTER_PROJECT
                },
                "payload": {
                    "kind": "selection",
                    "record": { "root": folder }
                }
            }
        }),
        ctx.clone(),
        state.clone(),
    )
    .await
}

#[tokio::test]
async fn a_program_act_needs_the_visitors_own_signed_consent_until_it_is_withdrawn() {
    use base64::Engine as _;
    use lillux::crypto::Signer as _;
    use ryeos_ui::program_consent::{
        PROGRAM_CONSENT_RECORD_SCHEMA, ProgramConsentBody, SignedProgramConsent,
    };

    // Delist the repository's UI publisher, so the shipped UI is a program.
    let (_tmp, _owner, mut state) = build_test_state_with_live_bundles();
    let mut delisted = shipped_program_authority_body();
    delisted["first_party_publishers"] = Value::Array(Vec::new());
    set_program_authority(&mut state, &delisted);

    // The visitor is the node operator, whose seat may register a project.
    let project = fixture_project_root(&state);
    let (session_id, session_ctx, producer, coordinate) =
        live_shipped_presentation_in_project(&state, &project).await;

    // The registration act runs through the program's own bundle, so it
    // compiles tagged as needing consent to that bundle.
    let binding = root_binding(&state, &session_id);
    assert!(binding.node_ui_publishers.is_empty());
    assert!(
        matches!(
            binding.affordances.get(PROJECTS_VIEW).and_then(|items| items.get(REGISTER_PROJECT)),
            Some(CompiledUiAffordance::Execution { requires_consent: Some(bundle), .. })
                if bundle == PROGRAM_BUNDLE
        ),
        "{:?} {:?}",
        binding.affordances.get(PROJECTS_VIEW),
        binding.attenuated
    );

    // The visitor's own key holds a live grant on this node, and the
    // visitor's signed requests arrive as that key.
    let visitor =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("load the fixture operator key");
    assert_eq!(binding.principal_id, visitor.principal_id());
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        visitor.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(visitor.verifying_key().as_bytes()),
        &[],
        "consent-visitor",
        "test:consent-visitor",
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .expect("grant the visitor's key");
    let signed_ctx = HandlerContext::new(visitor.principal_id(), Vec::new(), true)
        .with_signed_request_digest(Some("cd".repeat(32)));

    let state = Arc::new(state);
    let folder = tempfile::TempDir::new().expect("folder to register");

    // Without consent the act is refused at dispatch, typed.
    let refused = dispatch_register(&state, &session_ctx, &producer, &coordinate, folder.path())
        .await
        .expect_err("a program act without consent is refused");
    assert_eq!(
        refusal_code(&refused).as_deref(),
        Some(REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT),
        "{refused:#}"
    );

    // The visitor reads what it consents to, signs a record over it with its
    // own key, and stores it through a request signed by that same key.
    let described = ryeos_ui::handlers::ui_program_consent::handle_describe(
        json!({ "bundle": PROGRAM_BUNDLE }),
        signed_ctx.clone(),
        state.clone(),
    )
    .await
    .expect("describe the program");
    assert_eq!(described["first_party"], json!(false), "{described}");
    assert_eq!(described["consent"]["state"], json!("none"), "{described}");
    let text = |pointer: &str| {
        described
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("describe answers {pointer}: {described}"))
            .to_owned()
    };
    let body = ProgramConsentBody {
        schema: PROGRAM_CONSENT_RECORD_SCHEMA.to_owned(),
        bundle: PROGRAM_BUNDLE.to_owned(),
        publisher_fingerprint: text("/document/publisher_fingerprint"),
        manifest_digest: text("/manifest_digest"),
        consent_digest: text("/consent_digest"),
        signer: visitor.principal_id(),
        node: text("/node"),
    };
    assert_eq!(body.publisher_fingerprint, bundle_publisher());
    let signature = visitor
        .signing_key()
        .sign(&body.signing_bytes().expect("consent signing bytes"));
    let record = SignedProgramConsent {
        body,
        signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    let granted = ryeos_ui::handlers::ui_program_consent::handle_grant(
        json!({ "record": record }),
        signed_ctx.clone(),
        state.clone(),
    )
    .await
    .unwrap_or_else(|error| panic!("store the visitor's consent: {error:#}"));
    assert_eq!(granted["consent"]["state"], json!("current"), "{granted}");

    // The same act is now admitted past the consent gate. Whatever the
    // registration itself answers, it is not a consent refusal.
    if let Err(error) =
        dispatch_register(&state, &session_ctx, &producer, &coordinate, folder.path()).await
    {
        let code = refusal_code(&error);
        assert!(
            !matches!(
                code.as_deref(),
                Some(REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT | "program_consent_stale")
            ),
            "a consented act is refused for consent: {error:#}"
        );
    }

    // Withdrawn, the record is gone and the act is refused again.
    let withdrawn = ryeos_ui::handlers::ui_program_consent::handle_withdraw(
        json!({ "bundle": PROGRAM_BUNDLE }),
        signed_ctx.clone(),
        state.clone(),
    )
    .await
    .unwrap_or_else(|error| panic!("withdraw the visitor's consent: {error:#}"));
    assert_eq!(withdrawn["withdrawn"], json!(true), "{withdrawn}");
    let refused = dispatch_register(&state, &session_ctx, &producer, &coordinate, folder.path())
        .await
        .expect_err("a program act after withdrawal is refused");
    assert_eq!(
        refusal_code(&refused).as_deref(),
        Some(REFUSAL_PROGRAM_ACT_WITHOUT_CONSENT),
        "{refused:#}"
    );
}
