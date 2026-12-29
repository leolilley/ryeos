//! Shared test state builder for handler tests.
//!
//! Provides two modes:
//! - `build_test_state()`: empty engine for paths that reject before item
//!   resolution;
//! - `build_test_state_with_live_bundles()`: full engine with signed workspace
//!   bundles for paths that resolve or execute canonical item refs.
//!
//! Both return the Store owner between the directory and the application,
//! so `let (dir, _store_owner, state) = ...` drops the application, and every
//! Store `Arc` it holds, before the owner closes the Store and before the
//! directory is removed. The owner stays on the thread that built it.

use std::sync::Arc;

use ryeos_app::state::AppState;
use ryeos_app::test_support::{NativeTestState, TestStateStore};
use ryeos_engine::kind_registry::KindRegistry;

/// Authored test fixture consumed through the real Config resolver/compiler.
/// Test code signs this temporary project input with the established publisher;
/// it does not fabricate an effective Config identity or an admitted binding.
pub async fn live_presentation(
    state: &AppState,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    live_presentation_seeded(state, None).await
}

async fn live_presentation_seeded(
    state: &AppState,
    initial_surface: Option<&str>,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let root = fixture_project_root(state);
    live_presentation_in_project(state, &root, initial_surface).await
}

/// A project directory for the default presentation fixtures, beside the
/// state's app root: a project root may never be the node's app root, an
/// ancestor of it, or inside it. Created on first use and left empty; the
/// fixture Config itself is a bundle item.
pub fn fixture_project_root(state: &AppState) -> std::path::PathBuf {
    let app_root = &state.config.app_root;
    let name = app_root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".to_owned());
    let project = app_root.with_file_name(format!("{name}-fixture-project"));
    std::fs::create_dir_all(&project).expect("create the fixture project beside the app root");
    project
}

/// The presentation fixture bound to the project `spelling` names, launched
/// by the node operator. Its signed shared Config is an item of the state's
/// fixture bundle. `spelling` may be any equivalent path of the canonical root.
async fn live_presentation_in_project(
    state: &AppState,
    spelling: &std::path::Path,
    initial_surface: Option<&str>,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let mut body = String::from(
        "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Test presentation\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources: []\n    affordances: []\n",
    );
    if let Some(surface) = initial_surface {
        // JSON scalars are valid YAML scalars; no unescaped authored ref is
        // interpolated into this signed temporary Config fixture.
        body.push_str(&format!("  initial_surfaces:\n    - id: fixture\n      title: Fixture Surface\n      surface: {}\n", serde_json::to_string(surface).unwrap()));
    }
    // The shell's presentation config is read from installed bundles only,
    // so the fixture Config is a bundle item. Each call writes its own ref:
    // one state may open several presentations with different Surfaces.
    static NEXT_FIXTURE_CONFIG: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    let fixture_id = NEXT_FIXTURE_CONFIG.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let config_name = format!("test/presentation-{fixture_id}");
    write_fixture_bundle_item(state, &format!("config/{config_name}.yaml"), &body);
    let operator = operator_launch_context(state);
    let principal = operator.fingerprint.clone();
    let minted = crate::handlers::ui_launch_mint::handle(
        crate::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: format!("config:{config_name}"),
            project_path: Some(spelling.display().to_string()),
            user_principal_id: Some(principal.clone()),
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect("compile real signed shared Config fixture");
    claim_minted_presentation(state, &minted).await
}

/// A presentation whose one initial Surface is `surface_ref`, minted
/// by the seat `mint_as` names (in `project`, if given), with `user_principal_id` as the
/// launch states it (`None` for a key's own seat, `Some` for the hosted lane),
/// and its producer claimed. Returns the coordinate of that Surface, or the
/// mint's refusal.
pub async fn live_surface_presentation_as(
    state: &AppState,
    mint_as: ryeos_app::handler_context::HandlerContext,
    surface_ref: &str,
    user_principal_id: Option<String>,
    project: Option<&std::path::Path>,
) -> anyhow::Result<(
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
)> {
    let body = format!(
        "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Test presentation\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources: []\n    affordances: []\n  initial_surfaces:\n    - id: fixture\n      title: Fixture Surface\n      surface: {}\n",
        serde_json::to_string(surface_ref).unwrap()
    );
    static NEXT_SEAT_CONFIG: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    let config_name = format!(
        "test/seat-presentation-{}",
        NEXT_SEAT_CONFIG.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    write_fixture_bundle_item(state, &format!("config/{config_name}.yaml"), &body);
    let minted = crate::handlers::ui_launch_mint::handle(
        crate::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: format!("config:{config_name}"),
            project_path: project.map(|path| path.display().to_string()),
            user_principal_id,
            scopes: None,
        },
        mint_as,
        Arc::new(state.clone()),
    )
    .await?;
    let (id, ctx, producer, _) = claim_minted_presentation(state, &minted).await;
    let session = crate::state::get_ui_state(state)
        .unwrap()
        .browser_sessions
        .get_session(&id)
        .unwrap();
    let coordinate = session.presentations[&producer.presentation_id]
        .surfaces
        .values()
        .next()
        .expect("one authored initial Surface")
        .coordinate
        .clone();
    Ok((id, ctx, producer, coordinate))
}

/// The context of a caller that carries no key on a node with the UI
/// installed: unverified, no identity, holding exactly the shipped `no-key-ui`
/// role (the role the UI profiles name for a keyless request), read from its
/// signed file in the workspace's bundles.
pub fn keyless_ui_context() -> ryeos_app::handler_context::HandlerContext {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/ryeos-ui/.ryeos/node/roles/no-key-ui.yaml");
    let text = std::fs::read_to_string(&path).expect("read the shipped no-key-ui role");
    let body: serde_yaml::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
            .expect("the no-key-ui role is YAML");
    let role = ryeos_node_runtime::role::Role::parse("no-key-ui", &body)
        .expect("the shipped no-key-ui role reads");
    let grant = ryeos_node_runtime::role_gate::keyless_grant_for_test("no-key-ui", &role);
    let mut context =
        ryeos_app::handler_context::HandlerContext::anonymous().arriving_without_a_key();
    context.scopes = grant.unnarrowed_names();
    context.caller_grant = Some(grant);
    context
}

/// The node operator's launch authority: the context a project-bound launch
/// mints under. A non-operator seat is refused project roots until the
/// identity cut, so project-bound fixtures run as the configured operator.
/// The project is not registered: the operator's registry is node-global and
/// a launch only retains the directory it names.
pub fn operator_launch_context(state: &AppState) -> ryeos_app::handler_context::HandlerContext {
    local_operator_context(state, vec!["*".into()])
}

/// Register `checkout` for the node operator's owner under `name`, the way
/// `node.project.register` does, and declare the same name in the checkout's
/// manifest. A seat the operator launches on that checkout then states the
/// returned project.
pub fn register_operator_checkout(
    state: &AppState,
    checkout: &std::path::Path,
    name: &str,
) -> ryeos_state::project_identity::ProjectIdentity {
    let canonical = checkout.canonicalize().expect("canonical checkout");
    std::fs::create_dir_all(canonical.join(".ryeos")).expect("create the checkout's .ryeos");
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        format!("name: {name}\n"),
    )
    .expect("declare the project name");
    let operator = operator_launch_context(state);
    let owner = state
        .engine
        .trust_store
        .owner_for(&operator.fingerprint)
        .expect("the operator key acts for an owner")
        .principal;
    let identity = ryeos_state::project_identity::ProjectIdentity::new(
        owner,
        name.parse().expect("fixture project name"),
    );
    ryeos_node::project_registry::register(&ryeos_node::project_registry::RegistrationChange {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"0".repeat(64),
        path: &canonical,
        identity: &identity,
    })
    .expect("register the operator's checkout");
    identity
}

/// The operator's own store: a seat bound to the operator key reads and
/// writes the local registry, not a hosted principal's.
async fn operator_seat_store(state: &AppState) -> ryeos_app::principal::LockedPrincipalStore {
    ryeos_app::principal::PrincipalStore::locked_principal(
        &state.config.app_root,
        ryeos_app::principal::LOCAL_PRINCIPAL_ID,
    )
    .await
    .unwrap()
}

/// The host folders registered in the registry a
/// [`live_shipped_presentation`] seat reads: the operator's own.
pub async fn seat_registered_roots(state: &AppState) -> Vec<String> {
    let store = operator_seat_store(state).await;
    let projects = crate::handlers::ui_projects::load_projects(&store, state).unwrap();
    projects
        .projects
        .into_iter()
        .map(|entry| entry.root)
        .collect()
}

/// Append `project_root` to the registry a [`live_shipped_presentation`]
/// seat reads, the operator's own, and return its local id.
pub async fn add_fixture_project(state: &AppState, project_root: &std::path::Path) -> String {
    let project_root = project_root.canonicalize().unwrap();
    let store = operator_seat_store(state).await;
    let mut projects: crate::handlers::ui_projects::ProjectsFile =
        store.load_yaml(&store.paths().projects_config()).unwrap();
    let name = format!("second-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let identity = register_operator_checkout(state, &project_root, &name);
    let checkout_id = ryeos_app::project_registry::load_registrations(
        &state.config.app_root,
        state.identity.verifying_key(),
    )
    .expect("the registrations")
    .into_iter()
    .find(|loaded| loaded.registration.identity == identity)
    .and_then(|loaded| {
        loaded
            .registration
            .checkout_id(&project_root)
            .map(str::to_owned)
    })
    .expect("the checkout's id");
    let project_key = format!("{identity}/{checkout_id}");
    projects
        .projects
        .push(crate::handlers::ui_projects::ProjectEntry {
            project_key: project_key.clone(),
            name: "Second".into(),
            root: project_root.display().to_string(),
            added_at: lillux::time::iso8601_now(),
            tags: vec![],
        });
    store
        .write_yaml(&store.paths().projects_config(), &projects)
        .unwrap();
    project_key
}

/// A presentation under the shipped shared Config bound to `project_root`,
/// launched by the node operator. Its dialogs carry the
/// real project registry and Surface affordances, and the session retains the
/// pinned project directory.
pub async fn live_shipped_presentation_in_project(
    state: &AppState,
    project_root: &std::path::Path,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let operator = operator_launch_context(state);
    let principal = operator.fingerprint.clone();
    let minted = crate::handlers::ui_launch_mint::handle(
        crate::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: "config:ryeos/ui/presentation".into(),
            project_path: Some(project_root.display().to_string()),
            user_principal_id: Some(principal.clone()),
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect("compile the shipped shared Config in a project");
    claim_minted_presentation(state, &minted).await
}

/// [`live_shipped_presentation_in_project`] as the operator's own seat: the
/// launch names no hosted principal, so the seat holds the local operator
/// class at dispatch (it may register a host folder, for one).
pub async fn live_shipped_operator_seat_in_project(
    state: &AppState,
    project_root: &std::path::Path,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let operator = operator_launch_context(state);
    let minted = crate::handlers::ui_launch_mint::handle(
        crate::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: "config:ryeos/ui/presentation".into(),
            project_path: Some(project_root.display().to_string()),
            user_principal_id: None,
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect("compile the shipped shared Config in a project");
    claim_minted_presentation(state, &minted).await
}

/// A projectless presentation under the shipped shared Config, on a hosted-lane
/// seat of the operator's key: only the operator opens a Surface, and a
/// hosted-lane seat is not the operator's own, so operator-only acts are
/// refused to it. Its dialogs carry the real project registry affordances,
/// and nothing in it names a project.
pub async fn live_shipped_presentation(
    state: &AppState,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let operator = operator_launch_context(state);
    let principal = operator.fingerprint.clone();
    let minted = crate::handlers::ui_launch_mint::handle(
        crate::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: "config:ryeos/ui/presentation".into(),
            project_path: None,
            user_principal_id: Some(principal),
            scopes: None,
        },
        operator,
        Arc::new(state.clone()),
    )
    .await
    .expect("compile the shipped shared Config");
    claim_minted_presentation(state, &minted).await
}

/// Activate a minted session and claim its first presentation's producer.
async fn claim_minted_presentation(
    state: &AppState,
    minted: &serde_json::Value,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let id = minted["session_id"].as_str().unwrap().to_owned();
    let ui = crate::state::get_ui_state(state).unwrap();
    assert_eq!(
        ui.browser_sessions
            .consume_launch_token(minted["token"].as_str().unwrap()),
        Some(id.clone())
    );
    let (ctx, root) = session_context_and_root(state, &id);
    let producer = claim_presentation_in_session(state, &ctx, &root).await;
    (id, ctx, producer, root)
}

fn session_context_and_root(
    state: &AppState,
    id: &str,
) -> (
    ryeos_app::handler_context::HandlerContext,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let session = crate::state::get_ui_state(state)
        .unwrap()
        .browser_sessions
        .get_session(id)
        .unwrap();
    let root = session.attachments[&session.root_attachment_id].coordinate();
    let ctx = crate::invokers::browser_session_invocation::session_route_principal(
        id,
        session.user_principal_id.as_deref(),
        &session.granted_caps,
    )
    .handler_context();
    (ctx, root)
}

/// A further independently owned presentation in an existing session, with
/// its producer claimed.
pub async fn additional_presentation(
    state: &AppState,
    session_id: &str,
) -> ryeos_client_base::ui::UiPresentationProducer {
    let (ctx, root) = session_context_and_root(state, session_id);
    claim_presentation_in_session(state, &ctx, &root).await
}

async fn claim_presentation_in_session(
    state: &AppState,
    ctx: &ryeos_app::handler_context::HandlerContext,
    root: &crate::browser_session::BindingAttachmentCoordinate,
) -> ryeos_client_base::ui::UiPresentationProducer {
    let mut request = serde_json::to_value(root).unwrap();
    request["action"] = serde_json::json!("prepare");
    request["creation_request_id"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
    let prepared = ryeos_app::state::test_support::call_service(
        &crate::handlers::ui_seat::OPEN_DESCRIPTOR,
        request,
        ctx.clone(),
        Arc::new(state.clone()),
    )
    .await
    .expect("prepare independently owned presentation");
    let observed = ryeos_app::state::test_support::call_service(
        &crate::handlers::ui_seat::OPEN_DESCRIPTOR,
        serde_json::json!({
            "action":"observe", "presentation_id":prepared["presentation_id"],
            "thread_id":prepared["thread_id"], "chain_root_id":prepared["chain_root_id"]
        }),
        ctx.clone(),
        Arc::new(state.clone()),
    )
    .await
    .expect("observe exact initialization CAS predecessor");
    let observed: ryeos_client_base::ui::UiPresentationProducerObservation =
        serde_json::from_value(observed).unwrap();
    let mut claim = ryeos_client_base::ui::UiSeatControlRequest::Claim {
        schema: 2,
        operation_id: String::new(),
        presentation_id: observed.presentation_id,
        thread_id: observed.thread_id,
        chain_root_id: observed.chain_root_id,
        predecessor: observed.control_predecessor,
        intent_nonce: uuid::Uuid::new_v4().to_string(),
        claim: ryeos_client_base::ui::UiSeatProducerClaim::Fresh,
    };
    claim
        .assign_identity()
        .expect("derive exact control intent");
    let claimed = ryeos_app::state::test_support::call_service(
        &crate::handlers::ui_seat::OPEN_DESCRIPTOR,
        serde_json::to_value(claim).unwrap(),
        ctx.clone(),
        Arc::new(state.clone()),
    )
    .await
    .expect("claim exact presentation producer");
    ryeos_client_base::ui::UiPresentationProducer {
        presentation_id: claimed["presentation_id"].as_str().unwrap().into(),
        thread_id: claimed["thread_id"].as_str().unwrap().into(),
        producer_incarnation: claimed["producer_incarnation"].as_str().unwrap().into(),
    }
}

pub async fn live_presentation_with_surface(
    state: &AppState,
    surface_ref: &str,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let root = fixture_project_root(state);
    live_presentation_with_surface_in_project(state, &root, &root, surface_ref).await
}

/// The presentation fixture rooted in `project_root`, returning the
/// coordinate of its one authored initial Surface rather than the root.
pub async fn live_presentation_with_surface_in_project(
    state: &AppState,
    _project_root: &std::path::Path,
    spelling: &std::path::Path,
    surface_ref: &str,
) -> (
    String,
    ryeos_app::handler_context::HandlerContext,
    ryeos_client_base::ui::UiPresentationProducer,
    crate::browser_session::BindingAttachmentCoordinate,
) {
    let (id, ctx, producer, _) =
        live_presentation_in_project(state, spelling, Some(surface_ref)).await;
    let session = crate::state::get_ui_state(state)
        .unwrap()
        .browser_sessions
        .get_session(&id)
        .unwrap();
    let membership = &session.presentations[&producer.presentation_id];
    assert_eq!(membership.surfaces.len(), 1, "one authored initial Surface");
    let coordinate = membership
        .surfaces
        .values()
        .next()
        .unwrap()
        .coordinate
        .clone();
    (id, ctx, producer, coordinate)
}

/// The key fixture seats are minted for and fixture threads are launched by.
/// It has no registry record, so it acts for its own solo principal.
pub const FIXTURE_KEY: &str = "fp:b1e3ff24afcd9ccbc606e942d4e72066e9cc2a0b913cf364e59f5e80ccc588f7";

/// The project identity a fixture checkout at `root` states for
/// [`FIXTURE_KEY`]'s principal, named after the checkout's directory.
pub fn fixture_project_identity(
    root: &std::path::Path,
) -> ryeos_state::project_identity::ProjectIdentity {
    let raw = root
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let name = format!("p{}", cleaned.trim_start_matches(['.', '_', '-']));
    let name: String = name.chars().take(64).collect();
    let owner = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(
            FIXTURE_KEY
                .strip_prefix("fp:")
                .expect("fixture key is a fingerprint"),
        )
        .expect("an unrecorded key acts for itself")
        .principal;
    ryeos_state::project_identity::ProjectIdentity::new(
        owner,
        name.parse().expect("fixture project name"),
    )
}

pub fn launch_context(
    surface_ref: &str,
    project_root: Option<&str>,
    posture: crate::compiled_binding::EffectiveUiPosture,
    user_principal_id: Option<String>,
) -> crate::browser_session::LaunchContext {
    use std::collections::BTreeMap;

    use crate::compiled_binding::{CompiledUiBinding, SessionCompiledUiBinding};
    use ryeos_api::surface_views::EffectiveUiItemIdentity;
    use ryeos_engine::resolution::{EffectiveDefinitionDigest, TrustClass};

    crate::browser_session::LaunchContext {
        compiled_binding: Arc::new(SessionCompiledUiBinding {
            binding_digest: "11".repeat(32),
            posture,
            binding: CompiledUiBinding {
                view_sets: Default::default(),
                contract_revision: crate::UI_BINDING_CONTRACT_REVISION.to_string(),
                principal: crate::binding_principal::Principal::Named(FIXTURE_KEY.to_string()),
                signer_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
                ),
                project_root: project_root.map(str::to_string),
                request_engine_generation_identity: "generation:test".to_string(),
                node_policy_generation_digest: "22".repeat(32),
                surface: EffectiveUiItemIdentity {
                    chain: Vec::new(),
                    canonical_ref: surface_ref.to_string(),
                    effective_definition_digest: EffectiveDefinitionDigest::parse("33".repeat(32))
                        .expect("valid fixture digest"),
                    effective_trust_class: TrustClass::TrustedBundle,
                },
                views: BTreeMap::new(),
                sources: BTreeMap::new(),
                published_sources: Default::default(),
                affordances: BTreeMap::new(),
                surface_route: None,
                attenuated: Vec::new(),
                art: BTreeMap::new(),
                project_source_ceiling_digest: String::new(),
                forms: Default::default(),
            },
        }),
        presentation:
            ryeos_client_base::presentation::UiCompositionPresentation::from_effective_surface(
                serde_json::json!({"name": "test-surface"}),
            )
            .expect("fixture presentation"),
        granted_caps: vec!["ui.read".into()],
        timing: crate::browser_session::SessionTiming::new(
            std::time::Duration::from_secs(8 * 3600),
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(60),
        ),
        user_principal_id,
        operator_seat: Default::default(),
        project_authority: project_root.map(|project_root| {
            Arc::new(
                lillux::PinnedDirectory::open(std::path::Path::new(project_root))
                    .expect("open fixture project")
                    .expect("fixture project exists"),
            )
        }),
        registered_project_id: None,
        seat_project: ryeos_client_base::ui::UiSeatProject::Projectless,
    }
}

/// Give [`FIXTURE_KEY`] the live grant a session's minting key stands on: a
/// session acts with its minter's authority, so a fixture session is only as
/// live as this grant. Idempotent.
pub fn grant_fixture_minter(state: &AppState) {
    use base64::Engine as _;
    let bare = FIXTURE_KEY
        .strip_prefix("fp:")
        .expect("fixture key is a fingerprint");
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{bare}.toml"));
    if path.exists() {
        return;
    }
    // The grant file names the fingerprint and carries some public key; the
    // fixture key has no private half, so any key stands in.
    let stand_in = lillux::crypto::Ed25519SigningKey::from_seed(&[0x7e; 32]);
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        bare,
        &base64::engine::general_purpose::STANDARD.encode(stand_in.public_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("fixture-minter", &[]),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .expect("the fixture minter's grant");
}

pub fn mint_launch(
    state: &AppState,
    mut context: crate::browser_session::LaunchContext,
) -> (String, String) {
    grant_fixture_minter(state);
    let identity = state
        .engine
        .with_checked_bundle_generation(|generation| -> anyhow::Result<String> {
            Ok(generation.request_engine_generation_identity().to_owned())
        })
        .expect("live engine generation");
    {
        let binding = &mut Arc::make_mut(&mut context.compiled_binding).binding;
        binding.node_policy_generation_digest = state.node_policy.generation_digest().to_owned();
        binding.request_engine_generation_identity = identity;
    }
    let (session_id, token, _) = crate::state::get_ui_state(state)
        .expect("UI state")
        .browser_sessions
        .mint_token(context, 16, state.node_policy.generation_digest())
        .expect("mint test browser session");
    (session_id, token)
}

/// Run `future` under the authority `ui.invocations.dispatch` retains for one
/// call: the attachment, and the browser session it was resolved in. A
/// handler that reads its session through `require_compiled_ui_session` is
/// reachable only inside this scope, as it is in the daemon.
pub async fn with_dispatched_session<F>(
    state: &AppState,
    session_id: &str,
    attachment: Arc<crate::browser_session::AdmittedBindingAttachment>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    let session = crate::state::get_ui_state(state)
        .expect("UI state")
        .browser_sessions
        .get_session(session_id)
        .expect("live browser session");
    // The helper enters the dispatch scope the way dispatch does, with the
    // provenance of the source stated: it runs the handler as a source a
    // bundle item declared, so no project-authored restriction applies.
    crate::seat_auth::with_compiled_ui_source_session(&session, attachment, None, false, future)
        .await
}

fn service_descriptors() -> &'static [ryeos_app::service_registry::ServiceDescriptor] {
    static DESCRIPTORS: std::sync::OnceLock<Vec<ryeos_app::service_registry::ServiceDescriptor>> =
        std::sync::OnceLock::new();
    DESCRIPTORS
        .get_or_init(|| {
            ryeos_api::handlers::ALL
                .iter()
                .chain(crate::handlers::ALL.iter())
                .copied()
                .collect()
        })
        .as_slice()
}

/// The node policy snapshot the test state runs under; `public_origin` is the
/// browser-session policy's configured public origin.
fn test_node_policy(
    public_origin: Option<String>,
    seat_reads: Arc<dyn ryeos_node_runtime::node_policy::ErasedNodePolicy>,
) -> Arc<ryeos_node_runtime::node_policy::NodePolicySnapshot> {
    test_node_policy_with_pages(public_origin, seat_reads, &[])
}

fn test_node_policy_with_pages(
    public_origin: Option<String>,
    seat_reads: Arc<dyn ryeos_node_runtime::node_policy::ErasedNodePolicy>,
    page_origins: &[&str],
) -> Arc<ryeos_node_runtime::node_policy::NodePolicySnapshot> {
    Arc::new(
            ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
                ryeos_node_runtime::node_policy::default_launch_trust_record(),
                ryeos_node_runtime::node_policy::shipped_client_address_record(),
                Arc::new(ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy {
                    schema: ryeos_node_runtime::node_policy::sections::caller_roles::CURRENT_SCHEMA,
                    no_key: "no-key-ui".to_owned(),
                    unknown_key: ryeos_node_runtime::node_policy::sections::caller_roles::UnknownKeyRoles {
                        token: None,
                        listed: None,
                        open: None,
                    },
                }),
                ryeos_node_runtime::node_policy::default_authorization_record(),
                ryeos_node_runtime::node_policy::shipped_event_storage_record(),
                Arc::new(
                    ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
                ),
                Arc::new(
                    ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy {
                        schema: 8,
                        session_ttl_secs: 28800,
                        session_idle_secs: 3600,
                        launch_token_ttl_secs: 60,
                        session_scopes: vec!["*".to_owned()],
                        max_session_bootstrap_bytes: 4194304,
                        max_live_binding_attachments_per_session: 16,
                        max_presentations_per_session: 16,
                        max_surface_instances_per_presentation: 16,
                        max_art_grants: 256,
                        shared_presentation: ryeos_node_runtime::node_policy::sections::ui_browser_sessions::SharedPresentationPolicyLimits {
                            max_declaration_bytes: 65536,
                            max_dialogs: 16,
                            max_initial_surfaces: 16,
                            max_label_bytes: 128,
                            max_mount_id_bytes: 64,
                        },
                        seat: ryeos_node_runtime::node_policy::sections::ui_browser_sessions::SeatPolicy {
                            kind: "seat_session".to_owned(),
                            max_replay_frame_events: 64,
                            max_replay_frame_bytes: 4194304,
                        },
                        public_origin,
                        frame_ancestors: Vec::new(),
                        page_origins: page_origins.iter().map(|o| (*o).to_owned()).collect(),
                        preflight_max_age_secs: 600,
                    },
                ),
                seat_reads,
                Arc::new(
                    ryeos_node_runtime::node_policy::sections::ui_inspection::UiInspectionPolicy {
                        schema: 1,
                        max_event_limit: 500,
                        max_facet_page_events: 64,
                        max_facet_page_bytes: 524288,
                        max_facet_pages_per_thread: 8,
                        max_facet_pages_total: 64,
                    },
                ),
            ]),
        )
}

/// The `read_disclosure` policy exactly as the shipped standard profile carries
/// it, so tests that mint and dispatch against the shipped Surfaces run under
/// the policy the node ships.
pub fn shipped_seat_reads_record() -> Arc<dyn ryeos_node_runtime::node_policy::ErasedNodePolicy> {
    use ryeos_node_runtime::node_policy::NodePolicyContext;
    use ryeos_node_runtime::node_policy::NodePolicySection as _;
    use ryeos_node_runtime::node_policy::sections::read_disclosure::{
        ReadDisclosurePolicySection, SECTION_NAME,
    };

    let path = ryeos_engine::test_support::workspace_root()
        .join("bundles/.ryeos/node/init/profiles/standard.yaml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let profile: serde_json::Value = serde_yaml::from_str(&text).expect("parse standard profile");
    let body = profile["policies"][SECTION_NAME].clone();
    ReadDisclosurePolicySection
        .parse(
            &NodePolicyContext {
                section: SECTION_NAME.to_owned(),
                source_file: path,
                signer_fingerprint: "test".to_owned(),
            },
            &body,
        )
        .expect("shipped read_disclosure policy parses")
}

/// Replace the state's `read_disclosure` policy with `body`, parsed and
/// validated as the node loads it. Call before minting: a binding records
/// what the policy then admitted.
pub fn set_seat_reads(state: &mut AppState, body: &serde_json::Value) {
    use ryeos_node_runtime::node_policy::NodePolicyContext;
    use ryeos_node_runtime::node_policy::NodePolicySection as _;
    use ryeos_node_runtime::node_policy::sections::read_disclosure::{
        ReadDisclosurePolicySection, SECTION_NAME,
    };

    let record = ReadDisclosurePolicySection
        .parse(
            &NodePolicyContext {
                section: SECTION_NAME.to_owned(),
                source_file: "/test/read_disclosure.yaml".into(),
                signer_fingerprint: "test".to_owned(),
            },
            body,
        )
        .expect("test read_disclosure policy parses");
    state.node_policy = test_node_policy(None, record);
}

/// The default test state with the browser-session policy's public origin set.
pub fn build_test_state_with_public_origin(
    public_origin: &str,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let (tmp, store, mut state) = build_test_state();
    state.node_policy =
        test_node_policy(Some(public_origin.to_owned()), shipped_seat_reads_record());
    (tmp, store, state)
}

/// Give `state` a signed browser-session policy with a public origin and the
/// page origins it lists.
pub fn set_page_origins(state: &mut AppState, public_origin: &str, page_origins: &[&str]) {
    state.node_policy = test_node_policy_with_pages(
        Some(public_origin.to_owned()),
        shipped_seat_reads_record(),
        page_origins,
    );
}

/// Build a minimal AppState with an empty engine.
/// Suitable only for paths that reject before canonical item resolution.
pub fn build_test_state() -> (tempfile::TempDir, TestStateStore, AppState) {
    let tmpdir = tempfile::TempDir::new().unwrap();
    let native = NativeTestState::open(tmpdir.path()).expect("open native test state");
    let state_store = Arc::clone(native.store());
    let (store_owner, node) = native.into_parts();
    let (config, identity, write_barrier) = node.into_parts();
    let engine = Arc::new(
        ryeos_engine::engine::Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::ParserDispatcher::new(
                ryeos_engine::parsers::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        )
        // A registry with no records: every key acts for its own solo principal.
        .with_trust_store(ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[])),
    );
    let kind_profiles = Arc::new(
        ryeos_app::kind_profiles::KindProfileRegistry::build(None).with_test_profile(
            "seat_session",
            ryeos_app::kind_profiles::ThreadKindProfile {
                root_executable: false,
                supports_interrupt: false,
                supports_continuation: false,
                supports_operator_followup: false,
                acts_from_item: false,
                retirement_fence: true,
                listing: ryeos_engine::kind_registry::ThreadListing::ExactIdOnly,
            },
        ),
    );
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

    build_app_state(
        tmpdir,
        store_owner,
        config,
        identity,
        state_store,
        engine,
        threads,
        events,
        commands,
        write_barrier,
        event_streams,
    )
}

/// Build an AppState backed by the live workspace core + standard + ryeos UI bundles.
/// Suitable for happy-path topology/session tests that need real kind schemas,
/// verified item resolution, and effective-item composition.
pub fn build_test_state_with_live_bundles() -> (tempfile::TempDir, TestStateStore, AppState) {
    build_test_state_with_live_bundles_and(|_| {})
}

/// [`build_test_state_with_live_bundles`] with `configure` applied to the
/// engine before any service takes a handle to it, so a test that needs a
/// different trust store (a second operator signer, say) gets one engine
/// generation throughout.
pub fn build_test_state_with_live_bundles_and(
    configure: impl FnOnce(&mut ryeos_engine::engine::Engine),
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let tmpdir = tempfile::TempDir::new().unwrap();
    let native = NativeTestState::open(tmpdir.path()).expect("open native test state");
    let state_store = Arc::clone(native.store());
    let (store_owner, node) = native.into_parts();
    let (config, identity, write_barrier) = node.into_parts();
    let fixture_bundle = tmpdir.path().join(FIXTURE_BUNDLE_DIR);
    std::fs::create_dir_all(fixture_bundle.join(".ryeos")).expect("create fixture bundle root");
    let mut engine = build_live_bundle_engine(fixture_bundle);
    configure(&mut engine);
    let engine = Arc::new(engine);
    // The seat profile comes from the signed surface kind, exactly as on a
    // node: nothing is injected here.
    let kind_profiles = Arc::new(ryeos_app::kind_profiles::KindProfileRegistry::build(Some(
        &engine.kinds,
    )));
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

    build_app_state(
        tmpdir,
        store_owner,
        config,
        identity,
        state_store,
        engine,
        threads,
        events,
        commands,
        write_barrier,
        event_streams,
    )
}

pub fn local_operator_context(
    state: &AppState,
    scopes: Vec<String>,
) -> ryeos_app::handler_context::HandlerContext {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("load fixture operator");
    ryeos_app::handler_context::HandlerContext::new_with_authority(
        operator.principal_id(),
        scopes,
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

/// Directory name of the per-state bundle root that holds fixture items a
/// test signs with the development publisher key. It is an installed bundle
/// root of the test engine, so its items are bundle-space items.
const FIXTURE_BUNDLE_DIR: &str = "fixture-bundle";

/// The fixture bundle root of a state built with live bundles.
pub fn fixture_bundle_root(state: &AppState) -> std::path::PathBuf {
    state
        .engine
        .bundle_roots
        .iter()
        .find(|root| {
            root.file_name()
                .is_some_and(|name| name == FIXTURE_BUNDLE_DIR)
        })
        .cloned()
        .expect("state built with live bundles has a fixture bundle root")
}

/// Write one item into the state's fixture bundle, signed with the
/// development publisher key. `relative` is the path under the bundle's
/// `.ryeos` directory.
pub fn write_fixture_bundle_item(state: &AppState, relative: &str, body: &str) {
    let key = lillux::crypto::load_signing_key(
        &ryeos_engine::test_support::workspace_root().join(".dev-keys/PUBLISHER_DEV.pem"),
    )
    .expect("established development publisher key");
    let path = fixture_bundle_root(state).join(".ryeos").join(relative);
    std::fs::create_dir_all(path.parent().expect("fixture item parent")).unwrap();
    std::fs::write(path, lillux::signature::sign_content(body, &key, "#", None)).unwrap();
}

fn build_live_bundle_engine(fixture_bundle: std::path::PathBuf) -> ryeos_engine::engine::Engine {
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
    bundle_roots.push(fixture_bundle);

    ryeos_engine::engine::Engine::new(kinds, parser_dispatcher, bundle_roots)
        .with_trust_store(trust_store.clone())
        .with_node_trust_store(trust_store)
        .with_composers(composers)
}

// Test fixture: one argument per AppState component under test.
fn build_app_state(
    tmpdir: tempfile::TempDir,
    store_owner: TestStateStore,
    config: ryeos_node_runtime::config::Config,
    identity: ryeos_node_runtime::identity::NodeIdentity,
    state_store: Arc<ryeos_app::state_store::StateStore>,
    engine: Arc<ryeos_engine::engine::Engine>,
    threads: Arc<ryeos_app::thread_lifecycle::ThreadLifecycleService>,
    events: Arc<ryeos_app::event_store_service::EventStoreService>,
    commands: Arc<ryeos_app::command_service::CommandService>,
    write_barrier: ryeos_app::write_barrier::WriteBarrier,
    event_streams: Arc<ryeos_app::event_stream::ThreadEventHub>,
) -> (tempfile::TempDir, TestStateStore, AppState) {
    let service_descriptors = service_descriptors();
    let snapshot = ryeos_app::node_config::NodeConfigSnapshot {
        stale_bindings: Vec::new(),
        unadmitted_commands: Vec::new(),
        external_execution: Vec::new(),
        runtime_snapshot_production: Vec::new(),
        runtime_snapshot_qualification: Vec::new(),
        guest_runtime_materialization: Vec::new(),
        bundles: vec![],
        routes: test_ui_routes(),
        commands: vec![],
    };
    let test_command_registry =
        Arc::new(ryeos_runtime::CommandRegistry::from_records(&[], &Default::default()).unwrap());
    let test_auth = Arc::new(ryeos_runtime::authorizer::Authorizer::new());

    let controller_lifetime = store_owner.controller_lifetime();
    let state = AppState {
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
            let ext = ryeos_app::extension_state::ExtensionState::new();
            ext.insert(std::sync::Arc::new(crate::UiState::new()));
            ext.insert(Arc::new(ryeos_api::owner_resolvers::registry()));
            ext.insert(Arc::new(ryeos_api::value_resolvers::registry()));
            Arc::new(ext)
        },
        write_barrier: Arc::new(write_barrier),
        state_tasks: Default::default(),
        started_at: std::time::Instant::now(),
        started_at_iso: String::new(),
        catalog_health: ryeos_app::state::CatalogHealth {
            status: "ok".into(),
            missing_services: vec![],
        },
        services: Arc::new(ryeos_api::registry::build_service_registry_from(
            service_descriptors,
        )),
        service_descriptors,
        node_config: Arc::new(snapshot),
        external_placement_backends: Arc::new(Default::default()),
        external_candidate_connectors: Arc::new(Default::default()),
        external_provider_configurations: Arc::new(Default::default()),
        external_candidate_imports: Arc::new(Default::default()),
        node_policy: test_node_policy(None, shipped_seat_reads_record()),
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
    };
    admit_test_member(&state);
    grant_fixture_operator(&state);
    grant_fixture_minter(&state);

    (tmpdir, store_owner, state)
}

/// The key of the test state's non-operator member.
pub fn test_member_key() -> lillux::crypto::Ed25519SigningKey {
    lillux::crypto::Ed25519SigningKey::from_seed(&[0xab; 32])
}

/// The principal id of the test state's non-operator member: a key admitted
/// the way an admission-token claim admits one, holding nothing.
pub fn test_member_principal() -> String {
    format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&test_member_key().public_key())
    )
}

/// Give the fixture operator the live grant a node's first holder has, so a
/// session the operator mints stands on it.
fn grant_fixture_operator(state: &AppState) {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("load fixture operator");
    let bare = operator.principal_id();
    let bare = bare.strip_prefix("fp:").unwrap_or(&bare).to_owned();
    if state
        .config
        .authorized_keys_dir
        .join(format!("{bare}.toml"))
        .exists()
    {
        return;
    }
    ryeos_api::test_support::admit_key(state, operator.signing_key(), &["*"]);
}

fn admit_test_member(state: &AppState) {
    ryeos_api::test_support::admit_key(state, &test_member_key(), &[]);
}

fn test_ui_routes() -> Vec<ryeos_engine::route_raw::RawRouteSpec> {
    use std::collections::HashSet;

    use ryeos_engine::route_raw::{
        RawLimits, RawRequest, RawRequestBody, RawResponseSpec, RawRouteSpec,
    };

    let route = |id: &str, path: &str, method: &str, source: &str, source_config| RawRouteSpec {
        id: id.to_string(),
        path: path.to_string(),
        methods: HashSet::from([method.to_string()]),
        auth: "none".to_string(),
        auth_config: None,
        limits: RawLimits::default(),
        response: RawResponseSpec {
            mode: "json".to_string(),
            source: Some(source.to_string()),
            source_config,
            status: None,
            content_type: None,
            body_b64: None,
            frame_policy: false,
        },
        execute: None,
        request: RawRequest {
            body: RawRequestBody::Json,
        },
        source_file: "/test/route.yaml".into(),
        authority: None,
        required_caps: Vec::new(),
    };
    vec![
        route(
            "ui/launch",
            "/ui/launch/{token}",
            "GET",
            crate::handlers::ui_launch::DESCRIPTOR.service_ref,
            serde_json::json!({"token": "${path.token}"}),
        ),
        route(
            "ui/invocations/dispatch",
            "/ui/api/invocations/dispatch",
            "POST",
            crate::handlers::ui_invocations_dispatch::DESCRIPTOR.service_ref,
            serde_json::json!({}),
        ),
        route(
            "ui/session/seat/append",
            "/ui/api/session/seat/append",
            "POST",
            crate::handlers::ui_seat::APPEND_DESCRIPTOR.service_ref,
            serde_json::json!({}),
        ),
    ]
}

/// Run `future` as a compiled UI dispatch the dispatch owner associated with
/// the authenticated browser `session`, as `ui.invocations.dispatch` does.
pub async fn with_session_dispatch<F>(
    session: &crate::browser_session::BrowserSession,
    attachment: Arc<crate::browser_session::AdmittedBindingAttachment>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    crate::seat_auth::with_compiled_ui_source_session(session, attachment, None, false, future)
        .await
}

/// The context the session verifier hands a handler for the live cookie of
/// `session_id`, holding `scopes`. A `session:` principal string alone is not
/// a browser session: the session id travels in the minted grant.
pub fn session_handler_context(
    session_id: &str,
    scopes: Vec<String>,
) -> ryeos_app::handler_context::HandlerContext {
    let mut principal =
        crate::invokers::browser_session_invocation::session_route_principal(session_id, None, &[]);
    principal.scopes = scopes;
    principal.handler_context()
}

/// Call a seat service as a compiled binding dispatches it: the binding
/// holds `ryeos.execute.service.<ref>` for every service its sources and
/// affordances name, so the seat's context carries the called service's
/// capability before the gate judges it. A service whose owner is the
/// project its request names has that field filled with the seat's bound
/// project, as the dispatch fills it, when the call runs inside a compiled
/// attachment.
pub fn call_seat_service(
    descriptor: &ryeos_app::service_registry::ServiceDescriptor,
    params: serde_json::Value,
    mut ctx: ryeos_app::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<serde_json::Value>> + Send>>
{
    let capability = format!(
        "ryeos.execute.service.{}",
        descriptor.service_ref.trim_start_matches("service:")
    );
    if !ctx.scopes.contains(&capability) {
        ctx.scopes.push(capability);
    }
    let descriptor = *descriptor;
    let reads_named_project = crate::seat_project_field::reads_named_project(
        &shipped_service_metadata(descriptor.service_ref),
    );
    Box::pin(async move {
        let mut params = params;
        if reads_named_project && let Some(attachment) = crate::seat_auth::compiled_ui_attachment()
        {
            crate::seat_project_field::fill_seat_project(
                &mut params,
                crate::seat_auth::attachment_project_query_identity(&attachment)?.as_deref(),
            )?;
        }
        ryeos_app::state::test_support::call_service(&descriptor, params, ctx, state).await
    })
}

/// The top-level fields of a shipped service item, read from its own file
/// in the workspace's bundles.
fn shipped_service_metadata(
    service_ref: &str,
) -> std::collections::HashMap<String, serde_json::Value> {
    let relative = format!(
        ".ryeos/services/{}.yaml",
        service_ref.trim_start_matches("service:")
    );
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let path = std::fs::read_dir(&bundles)
        .expect("the workspace's bundles")
        .map(|entry| entry.expect("a bundle").path().join(&relative))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("no shipped service item for {service_ref}"));
    serde_yaml::from_str(&std::fs::read_to_string(&path).expect("read the item"))
        .expect("parse the item")
}
