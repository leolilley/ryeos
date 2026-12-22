//! Exact binding reuse keeps source testimony and destination admission separate.
use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use ryeos_api::handlers::external_content_import;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::operator_external_content::{ImportRequest, RetainedBindingImportRequest};
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, NodeIdentity, WildcardPolicy};
use ryeos_node_runtime::node_policy::sections::external_content::{
    ContentTierLimits, ExternalContentImportLimits, ExternalContentImportPolicyRecord,
    ManagedExternalContentPolicy,
};
use ryeos_state::objects::{ExternalContentBinding, ExternalContentConsumerAuthority};
use serde_json::json;

/// Returns the Store owner ahead of the application, so the caller's bindings
/// drop the application before the owner closes the Store.
fn fixture(
    large_tier: bool,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    HandlerContext,
    String,
    String,
) {
    fixture_on(large_tier, test_state::build_test_state())
}

/// The same fixture over a caller-built state, for tests that resolve real
/// kind contracts (the live-bundle engine).
fn fixture_on(
    large_tier: bool,
    built: (
        tempfile::TempDir,
        ryeos_app::test_support::TestStateStore,
        AppState,
    ),
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    HandlerContext,
    String,
    String,
) {
    let (tmp, store_owner, mut state) = built;
    let closure = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()
        .unwrap()
        .clone();
    state.node_policy = Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            Arc::new(closure),
            Arc::new(ExternalContentImportPolicyRecord {
                schema: ryeos_node_runtime::node_policy::sections::external_content::EXTERNAL_CONTENT_POLICY_SCHEMA,
                declared_roots: std::collections::BTreeMap::new(),
                roots: Default::default(),
                limits: ExternalContentImportLimits {
                    max_depth: 4,
                    max_entries: 16,
                    max_file_bytes: 1024,
                    max_total_bytes: 4096,
                    store_budget_bytes: 8192,
                    minimum_free_bytes: 1,
                },
                content_tier: ContentTierLimits{
                    max_entries: 8,
                    max_file_bytes: 1024,
                    max_total_bytes: 1024,
                    max_manifest_bytes: 4096,
                },
                managed_activation: ManagedExternalContentPolicy {
                    enabled: false,
                    limits: None,
                },
            }),
        ]),
    );
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let scopes = vec!["ryeos.execute.service.external-content/import".to_owned()];
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("test operator", &scopes),
        "2026-09-07T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap();
    // The handler is called directly, so the context carries the proof the
    // service gate would have attached.
    let context = ryeos_app::test_support_grants::judged_at_scope_any(
        HandlerContext::new_with_authority(
            operator.principal_id(),
            scopes,
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        ),
        "ryeos.execute.service.external-content/import",
    );
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let blob = cas.store_blob(b"exact input").unwrap();
    let kind = if large_tier {
        ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND
    } else {
        ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND
    };
    let schema = if large_tier {
        ryeos_state::objects::EXTERNAL_LARGE_CONTENT_SCHEMA
    } else {
        ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA
    };
    let manifest = cas
        .store_object(&json!({
            "kind":kind, "schema":schema,
            "entries":[{"path":"content", "kind":"file", "mode":420, "blob_hash":blob, "size":11}],
            "entry_count":1, "total_bytes":11,
        }))
        .unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        operator.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    let binding = ExternalContentBinding::active(
        manifest.clone(),
        kind.to_owned(),
        ExternalContentConsumerAuthority::installed_bundle(
            "tool:test/source".to_owned(),
            "a".repeat(64),
        )
        .unwrap(),
        state.identity.fingerprint().to_owned(),
        operator.fingerprint().to_owned(),
        grant.source_file_hash,
    )
    .unwrap();
    let binding_hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.ensure_current_external_content_binding_epoch(&guard)?;
            db.advance_generic_head_ref(
                ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                &binding.binding_subject_id,
                &binding_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    drop(guard);
    (
        tmp,
        store_owner,
        Arc::new(state),
        context,
        binding_hash,
        manifest,
    )
}

fn request(hash: &str, maximum_bytes: u64) -> ImportRequest {
    request_with_owner(hash, maximum_bytes, None)
}

fn request_with_owner(
    hash: &str,
    maximum_bytes: u64,
    binding_owner_principal: Option<String>,
) -> ImportRequest {
    ImportRequest::RetainedBinding(RetainedBindingImportRequest {
        binding_hash: hash.to_owned(),
        maximum_bytes,
        binding_owner_principal,
    })
}

fn replace_binding_with_remote_owner(
    directory: &tempfile::TempDir,
    state: &Arc<AppState>,
    binding_hash: &str,
) -> (String, String) {
    let remote_origin = format!("site:{}", "c".repeat(64));
    let remote = NodeIdentity::load(&directory.path().join("remote-principal.pem")).unwrap();
    let scopes = vec!["ryeos.execute.service.external-content/activate".to_owned()];
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        remote.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(remote.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("remote binding owner", &scopes),
        "2026-09-07T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &state.identity,
        WildcardPolicy::Reject,
        false,
        Some(&remote_origin),
        false,
    )
    .unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        remote.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let previous =
        ExternalContentBinding::from_value(&cas.get_object(binding_hash).unwrap().unwrap())
            .unwrap();
    let binding = ExternalContentBinding::active(
        previous.manifest_hash,
        previous.manifest_kind,
        previous.consumer,
        previous.target_node_fingerprint,
        remote.fingerprint().to_owned(),
        grant.source_file_hash.clone(),
    )
    .unwrap();
    let replacement_hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.advance_generic_head_ref(
                ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                &binding.binding_subject_id,
                &replacement_hash,
                Some(binding_hash),
                &signer,
                &guard,
            )
        })
        .unwrap();
    (remote.principal_id(), replacement_hash)
}

fn publish_binding_for_consumer(
    state: &Arc<AppState>,
    source_binding_hash: &str,
    consumer: ExternalContentConsumerAuthority,
) -> String {
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let source =
        ExternalContentBinding::from_value(&cas.get_object(source_binding_hash).unwrap().unwrap())
            .unwrap();
    let binding = ExternalContentBinding::active(
        source.manifest_hash,
        source.manifest_kind,
        consumer,
        source.target_node_fingerprint,
        source.authorized_by,
        source.authorizer_grant_digest,
    )
    .unwrap();
    let binding_hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.ensure_current_external_content_binding_epoch(&guard)?;
            db.advance_generic_head_ref(
                ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                &binding.binding_subject_id,
                &binding_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    binding_hash
}

fn fixture_bundle_engine(
    bundle_root: &std::path::Path,
    publisher: &NodeIdentity,
) -> Arc<ryeos_engine::engine::Engine> {
    let trusted_signer = |verifying_key: lillux::crypto::PublicKey, label: &str| {
        ryeos_engine::trust::TrustedSigner {
            fingerprint: lillux::signature::compute_fingerprint(&verifying_key),
            verifying_key,
            label: Some(label.to_owned()),
        }
    };
    let trust = ryeos_engine::trust::TrustStore::from_signers(vec![
        trusted_signer(
            ryeos_engine::test_support::platform_author_verifying_key(),
            "platform author",
        ),
        trusted_signer(
            ryeos_engine::test_support::dev_publisher_verifying_key(),
            "dev publisher",
        ),
        trusted_signer(publisher.verifying_key().clone(), "f05 fixture publisher"),
    ]);
    let core = ryeos_engine::test_support::core_bundle_root();
    let workflow = ryeos_engine::test_support::workflow_bundle_roots();
    let ui = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui");
    let mut kind_roots = vec![core.join(".ryeos/node/engine/kinds")];
    kind_roots.extend(
        workflow
            .iter()
            .map(|root| root.join(".ryeos/node/engine/kinds")),
    );
    let kinds = ryeos_engine::kind_registry::KindRegistry::load_base(&kind_roots, &trust).unwrap();
    let mut roots = vec![core];
    roots.extend(workflow);
    roots.push(ui);
    roots.push(bundle_root.to_path_buf());
    let registered = [
        "core",
        "knowledge",
        "directive",
        "graph",
        "ryeos-ui",
        "f05-fixture",
    ]
    .into_iter()
    .zip(roots.iter().cloned())
    .map(
        |(name, canonical_root)| ryeos_engine::item_resolution::RegisteredBundleRoot {
            owned_namespaces: Vec::new(),
            name: name.to_owned(),
            canonical_root,
        },
    )
    .collect();
    let (parsers, _) =
        ryeos_engine::parsers::ParserRegistry::load_base(&roots, &trust, &kinds).unwrap();
    let handlers = ryeos_engine::test_support::load_live_handler_registry();
    let dispatcher = ryeos_engine::parsers::ParserDispatcher::new(parsers, Arc::clone(&handlers));
    let composers =
        ryeos_engine::composers::ComposerRegistry::from_kinds(&kinds, &handlers).unwrap();
    Arc::new(
        ryeos_engine::engine::Engine::new(kinds, dispatcher, roots)
            .with_registered_bundle_roots(registered)
            .with_trust_store(trust.clone())
            .with_node_trust_store(trust)
            .with_composers(composers),
    )
}

fn write_managed_activation_fixture_bundle(
    bundle_root: &std::path::Path,
    publisher: &NodeIdentity,
    manifest_hash: &str,
) {
    let ai = bundle_root.join(".ryeos");
    std::fs::create_dir_all(ai.join("tools/test")).unwrap();
    let manifest = r#"name: f05-fixture
version: "0.1.0"
description: F05 managed activation authority fixture
provides_kinds: []
requires_kinds: [tool]
uses_kinds: []
"#;
    std::fs::write(
        ai.join("manifest.yaml"),
        lillux::signature::sign_content(manifest, publisher.signing_key(), "#", None),
    )
    .unwrap();
    let tool = format!(
        r#"category: test
name: source
version: "1.0.0"
description: Exact managed activation consumer fixture
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
filesystem_authority: captured_execution
network_authority: isolated
external_content:
  - id: content
    kind: tree
    mode: pinned
    digest: {manifest_hash}
    mount_root: project
    mount: content
config:
  command: "bin:ryeos-core-tools"
  args: ["--help"]
  input_data: "${{params_json}}"
  timeout_secs: 10
"#
    );
    std::fs::write(
        ai.join("tools/test/source.yaml"),
        lillux::signature::sign_content(&tool, publisher.signing_key(), "#", None),
    )
    .unwrap();
}

async fn bind_through_managed_activation_owner(
    bundle: &tempfile::TempDir,
    publisher: &NodeIdentity,
    manifest_value: &serde_json::Value,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    String,
    String,
    ryeos_engine::resolution::ResolutionOutput,
) {
    let manifest_hash = ryeos_state::objects::canonical_value_digest(manifest_value).unwrap();
    write_managed_activation_fixture_bundle(bundle.path(), publisher, &manifest_hash);
    let engine = fixture_bundle_engine(bundle.path(), publisher);
    let (state_dir, store_owner, mut state) = test_state::build_test_state_with_engine(engine);
    let closure = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy>()
        .unwrap()
        .clone();
    state.node_policy = Arc::new(
        ryeos_node_runtime::node_policy::NodePolicySnapshot::from_test_records(vec![
            Arc::new(closure),
            Arc::new(ExternalContentImportPolicyRecord {
                schema: ryeos_node_runtime::node_policy::sections::external_content::EXTERNAL_CONTENT_POLICY_SCHEMA,
                declared_roots: std::collections::BTreeMap::new(),
                roots: Default::default(),
                limits: ExternalContentImportLimits {
                    max_depth: 4,
                    max_entries: 16,
                    max_file_bytes: 1024,
                    max_total_bytes: 4096,
                    store_budget_bytes: 8192,
                    minimum_free_bytes: 1,
                },
                content_tier: ContentTierLimits{
                    max_entries: 8,
                    max_file_bytes: 1024,
                    max_total_bytes: 1024,
                    max_manifest_bytes: 4096,
                },
                managed_activation: ManagedExternalContentPolicy {
                    enabled: false,
                    limits: None,
                },
            }),
        ]),
    );
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let scopes = vec!["ryeos.execute.service.external-content/activate".to_owned()];
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "managed activation fixture operator",
            &scopes,
        ),
        "2026-09-18T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap();

    let request_digest = "f".repeat(64);
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let cas = authority.cas_store().unwrap();
    assert_eq!(cas.store_object(manifest_value).unwrap(), manifest_hash);
    let key =
        ryeos_state::DurableCasPublicationKey::external_content_import(&request_digest).unwrap();
    let mut stage = authority
        .require_recovery()
        .unwrap()
        .begin_durable_cas_upload_admitted(
            &guard,
            operator.fingerprint(),
            "external-content-import",
            &key,
            None,
        )
        .unwrap();
    stage
        .protect_cas_closure(&guard, [manifest_hash.as_str()], std::iter::empty())
        .unwrap();
    let staging_id = stage.staging_id().to_owned();
    drop(stage);
    drop(guard);

    let component = ryeos_app::managed_external_content::ManagedActivationComponent {
        id: "content".to_owned(),
        storage: ryeos_app::managed_external_content::ManagedComponentStorage::Content,
        shape:
            ryeos_app::managed_external_content::ManagedActivationComponentShape::WholeArchiveTree {
                source: "archive".to_owned(),
                prefix: "content".to_owned(),
                bounds: ryeos_app::managed_external_content::ManagedActivationComponentBounds {
                    maximum_entries: 16,
                    maximum_depth: 4,
                    maximum_file_bytes: 1024,
                    maximum_total_bytes: 4096,
                },
            },
    };
    let activation =
        ryeos_app::managed_external_content::ResolvedManagedExternalContentActivation {
            activation_ref: "config:test/activation".to_owned(),
            activation_program_digest: "1".repeat(64),
            publisher_fingerprint: publisher.fingerprint().to_owned(),
            document: ryeos_app::managed_external_content::ManagedExternalContentActivation {
                schema: ryeos_app::managed_external_content::MANAGED_ACTIVATION_SCHEMA.to_owned(),
                consumer_ref: "tool:test/source".to_owned(),
                sources: Vec::new(),
                components: vec![component.clone()],
            },
            components: vec![
                ryeos_app::managed_external_content::ResolvedManagedActivationComponent {
                    recipe: component,
                    expected_manifest_hash: manifest_hash.clone(),
                    expected_manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND
                        .to_owned(),
                    declaration_kind: ryeos_engine::external_content::ExternalContentKind::Tree,
                    declaration_mount_root:
                        ryeos_engine::external_content::ExternalContentMountRoot::ExecutionRuntime,
                    declaration_mount: "runtime".into(),
                    qualification_allowance: None,
                    capture_bounds:
                        ryeos_app::managed_external_content::ManagedActivationComponentBounds {
                            maximum_entries: 16,
                            maximum_depth: 4,
                            maximum_file_bytes: 1024,
                            maximum_total_bytes: 4096,
                        },
                    expected_file_sha256: None,
                },
            ],
        };
    let state = Arc::new(state);
    let binding = ryeos_app::operator_external_content::bind_managed_activation_component(
        Arc::clone(&state),
        operator.fingerprint().to_owned(),
        &activation,
        ryeos_app::operator_external_content::BindRequest {
            staging_id,
            request_digest,
            manifest_hash: manifest_hash.clone(),
            consumer_ref: Some("tool:test/source".to_owned()),
            consumer_kind: ryeos_app::operator_external_content::BindConsumerKind::InstalledBundle,
            project_identity: None,
            project_snapshot_hash: None,
            project_path: None,
            product_selections: None,
            product_owner_principal: None,
        },
    )
    .await
    .unwrap();
    let resolution = state
        .engine
        .effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            item_ref: ryeos_engine::canonical_ref::CanonicalRef::parse("tool:test/source").unwrap(),
            expected_kind: Some("tool".to_owned()),
            project_root: None,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        })
        .unwrap();
    (
        state_dir,
        store_owner,
        state,
        binding.binding_hash,
        manifest_hash,
        resolution,
    )
}

fn portable_policy() -> ryeos_engine::runtime_registry::LaunchContentExternalPolicy {
    ryeos_engine::runtime_registry::LaunchContentExternalPolicy {
        allowed_mount_roots: vec![ryeos_state::objects::ExternalContentMountRoot::Project],
        max_declarations: 1,
        large_content_max_total_bytes: None,
    }
}

#[tokio::test]
async fn managed_bundle_binding_survives_pinned_preview_but_cannot_substitute_project_composition()
{
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_app::external_content_admission::{
        admit_portable_content_dependency_in_publication, preview_portable_content_dependency,
    };
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace, SubjectResolutionAuthority};
    use ryeos_engine::resolution::TrustClass;

    let bundle = tempfile::tempdir().unwrap();
    let publisher = NodeIdentity::create(&bundle.path().join("publisher.pem")).unwrap();
    let manifest_value = json!({
        "kind": ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
        "schema": ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
        "entries": [],
        "entry_count": 0,
        "total_bytes": 0,
    });
    let (_state_dir, _store_owner, state, installed_binding_hash, _manifest_hash, fixed_bundle) =
        bind_through_managed_activation_owner(&bundle, &publisher, &manifest_value).await;
    let policy = portable_policy();
    let generation = SubjectResolutionAuthority::PinnedGeneration {
        snapshot_hash: "d".repeat(64),
    };
    let project: ryeos_state::project_identity::ProjectIdentity =
        format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap();
    let stated = ryeos_engine::contracts::LogicalProject::Stated(project.clone());

    // Managed activation publishes this exact InstalledBundle authority. An
    // outer pinned execution does not reclassify an unchanged bundle-owned
    // declaration, so preview and launch admission must select that head.
    let preview =
        preview_portable_content_dependency(&state, &fixed_bundle, &policy, &generation, &stated)
            .unwrap();
    assert!(preview.ready_for_admission);
    assert_eq!(
        preview.declarations[0].binding_digest.as_deref(),
        Some(installed_binding_hash.as_str())
    );
    let mut admitted_fixed = fixed_bundle.clone();
    let mut fixed_publication = None;
    admit_portable_content_dependency_in_publication(
        &state,
        &mut admitted_fixed,
        &policy,
        &generation,
        &stated,
        None,
        &mut fixed_publication,
    )
    .unwrap();
    assert!(fixed_publication.is_some());

    // The same bundle root binds to the project identity once its effective
    // definition includes a project contributor. The installed binding is an
    // incompatible authority, not a fallback candidate.
    let mut composed = fixed_bundle;
    let mut project_contributor = composed.root.clone();
    project_contributor.requested_id = "project/relationship".into();
    project_contributor.resolved_ref = "config:project/relationship".into();
    project_contributor.source_space = ItemSpace::Project;
    project_contributor.source_root = ItemSourceRoot::Project;
    project_contributor.trust_class = TrustClass::TrustedProject;
    project_contributor.signer_fingerprint = Some("e".repeat(64));
    composed.ancestors.push(project_contributor);

    let missing =
        preview_portable_content_dependency(&state, &composed, &policy, &generation, &stated)
            .unwrap();
    assert!(!missing.ready_for_admission);
    assert_eq!(missing.declarations[0].status, "missing_binding");
    assert!(missing.declarations[0].binding_digest.is_none());
    let error = admit_portable_content_dependency_in_publication(
        &state,
        &mut composed.clone(),
        &policy,
        &generation,
        &stated,
        None,
        &mut None,
    )
    .err()
    .expect("installed binding must not substitute for project-composed authority");
    assert!(error.downcast_ref::<ryeos_app::external_content_admission::ExternalContentBindingUnavailable>().is_some());

    let project_binding_hash = publish_binding_for_consumer(
        &state,
        &installed_binding_hash,
        ExternalContentConsumerAuthority::project_product(project),
    );
    let ready =
        preview_portable_content_dependency(&state, &composed, &policy, &generation, &stated)
            .unwrap();
    assert!(ready.ready_for_admission);
    assert_eq!(
        ready.declarations[0].binding_digest.as_deref(),
        Some(project_binding_hash.as_str())
    );
    let mut admitted_composed = composed;
    let mut composed_publication = None;
    admit_portable_content_dependency_in_publication(
        &state,
        &mut admitted_composed,
        &policy,
        &generation,
        &stated,
        None,
        &mut composed_publication,
    )
    .unwrap();
    assert!(composed_publication.is_some());
}

#[test]
fn portable_content_binds_to_the_admitted_project_identity_for_preview_and_launch() {
    use ryeos_app::external_content_admission::{
        ExternalContentBindingUnavailable, ExternalContentProjectIdentityAbsent,
        admit_portable_content_dependency_in_publication, preview_portable_content_dependency,
    };
    use ryeos_engine::contracts::{
        LogicalProject, LogicalProjectAbsence, SubjectResolutionAuthority,
    };

    let (_tmp, _store_owner, state, _context, source_binding_hash, manifest_hash) = fixture(false);
    let resolution = project_consumer(&manifest_hash);
    let project: ryeos_state::project_identity::ProjectIdentity =
        format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap();
    let stated = LogicalProject::Stated(project.clone());
    let binding_hash = publish_binding_for_consumer(
        &state,
        &source_binding_hash,
        ExternalContentConsumerAuthority::project_product(project),
    );
    let policy = portable_policy();
    // The binding names the project, not a generation: every generation of
    // the same established project selects the same binding.
    for subject in [
        SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "d".repeat(64),
        },
        SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "f".repeat(64),
        },
        SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: "e".repeat(64),
            current_operational_generation: "d".repeat(64),
        },
        SubjectResolutionAuthority::LiveFs,
    ] {
        let preview =
            preview_portable_content_dependency(&state, &resolution, &policy, &subject, &stated)
                .unwrap();
        assert!(preview.ready_for_admission);
        assert_eq!(
            preview.declarations[0].binding_digest.as_deref(),
            Some(binding_hash.as_str())
        );
        let mut admitted = resolution.clone();
        let mut publication = None;
        admit_portable_content_dependency_in_publication(
            &state,
            &mut admitted,
            &policy,
            &subject,
            &stated,
            None,
            &mut publication,
        )
        .unwrap();
        assert!(publication.is_some());
    }
    let generation = SubjectResolutionAuthority::PinnedGeneration {
        snapshot_hash: "d".repeat(64),
    };
    // Another project does not borrow this project's binding.
    let other = LogicalProject::Stated(format!("pid:v1:{}/beta", "9".repeat(64)).parse().unwrap());
    assert!(
        !preview_portable_content_dependency(&state, &resolution, &policy, &generation, &other)
            .unwrap()
            .ready_for_admission
    );
    let error = admit_portable_content_dependency_in_publication(
        &state,
        &mut resolution.clone(),
        &policy,
        &generation,
        &other,
        None,
        &mut None,
    )
    .err()
    .expect("another project must not borrow the admitted project binding");
    assert!(
        error
            .downcast_ref::<ExternalContentBindingUnavailable>()
            .is_some()
    );
    // No established identity: a typed refusal, and no binding is looked up.
    let absent = LogicalProject::Absent(LogicalProjectAbsence::NotStated);
    let error =
        preview_portable_content_dependency(&state, &resolution, &policy, &generation, &absent)
            .unwrap_err();
    assert!(
        error
            .downcast_ref::<ExternalContentProjectIdentityAbsent>()
            .is_some()
    );
    let error = admit_portable_content_dependency_in_publication(
        &state,
        &mut resolution.clone(),
        &policy,
        &generation,
        &absent,
        None,
        &mut None,
    )
    .err()
    .expect("an absent project identity must be refused");
    assert_eq!(
        error
            .downcast_ref::<ExternalContentProjectIdentityAbsent>()
            .unwrap()
            .reason,
        LogicalProjectAbsence::NotStated
    );
}

#[tokio::test]
async fn exact_binding_reuse_preserves_manifest_and_independent_durable_stage() {
    for large_tier in [false, true] {
        let (_tmp, _store_owner, state, context, binding_hash, manifest_hash) = fixture(large_tier);
        let first = external_content_import::handle(
            request(&binding_hash, 11),
            context.clone(),
            Arc::clone(&state),
        )
        .await
        .unwrap();
        let second = external_content_import::handle(
            request(&binding_hash, 11),
            context.clone(),
            Arc::clone(&state),
        )
        .await
        .unwrap();
        assert_eq!(first["manifest_hash"], manifest_hash);
        assert_eq!(first["total_bytes"], 11);
        assert_eq!(first["request_digest"], second["request_digest"]);
        assert_ne!(first["staging_id"], second["staging_id"]);
        let authority = state.state_store.pinned_state_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let binding =
            ExternalContentBinding::from_value(&cas.get_object(&binding_hash).unwrap().unwrap())
                .unwrap();
        ryeos_app::operator_external_content::release(
            Arc::clone(&state),
            context.clone(),
            ryeos_app::operator_external_content::ReleaseRequest {
                binding_subject_id: binding.binding_subject_id,
            },
        )
        .await
        .unwrap();
        assert!(
            external_content_import::handle(
                request(&binding_hash, 11),
                context,
                Arc::clone(&state)
            )
            .await
            .is_err()
        );
        // Receipt is reloaded from durable recovery, not a retained in-memory
        // stage handle. Source release cannot turn its admitted bytes into a
        // destination grant, nor invalidate the separate completed import.
        let guard = authority.acquire_shared_guard().unwrap();
        let stage = authority
            .require_recovery()
            .unwrap()
            .open_durable_cas_upload_admitted(
                &guard,
                first["staging_id"].as_str().unwrap(),
                &binding.authorized_by,
            )
            .unwrap();
        stage.ensure_protects_object(&manifest_hash).unwrap();
        assert!(stage.admitted_target_hash().is_none());
        stage
            .ensure_publication_contract(
                &ryeos_state::DurableCasPublicationKey::external_content_import(
                    first["request_digest"].as_str().unwrap(),
                )
                .unwrap(),
                None,
            )
            .unwrap();
    }
}

#[tokio::test]
async fn local_operator_explicitly_imports_an_admitted_remote_owned_binding() {
    // The remote principal is an operator here only as an active Operator-role
    // signer of this node, so register its key before the state is shared.
    let (directory, store_owner, mut built_state) = test_state::build_test_state();
    let remote_key = NodeIdentity::create(&directory.path().join("remote-principal.pem")).unwrap();
    test_state::add_operator_role_signer(
        &mut built_state,
        remote_key.signing_key(),
        ryeos_engine::trust::SignerStatus::Active,
    );
    let (directory, _store_owner, state, context, original_hash, manifest_hash) =
        fixture_on(false, (directory, store_owner, built_state));
    let (remote_principal, binding_hash) =
        replace_binding_with_remote_owner(&directory, &state, &original_hash);

    let absent_owner = external_content_import::handle(
        request(&binding_hash, 11),
        context.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap_err();
    assert!(format!("{absent_owner:#}").contains("declared binding operator"));

    let wrong_owner = external_content_import::handle(
        request_with_owner(&binding_hash, 11, Some(format!("fp:{}", "b".repeat(64)))),
        context.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap_err();
    assert!(format!("{wrong_owner:#}").contains("grant was revoked"));

    let imported = external_content_import::handle(
        request_with_owner(&binding_hash, 11, Some(remote_principal.clone())),
        context.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    assert_eq!(imported["manifest_hash"], manifest_hash);

    let remote_identity =
        NodeIdentity::load(&directory.path().join("remote-principal.pem")).unwrap();
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        remote_identity.fingerprint(),
        &base64::engine::general_purpose::STANDARD
            .encode(remote_identity.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "changed remote binding owner",
            &[
                "ryeos.execute.service.external-content/activate".to_owned(),
                "ryeos.execute.service.external-content/product".to_owned(),
            ],
        ),
        "2026-09-07T00:00:01Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &state.identity,
        WildcardPolicy::Reject,
        false,
        Some(&format!("site:{}", "c".repeat(64))),
        false,
    )
    .unwrap();
    let changed_grant = external_content_import::handle(
        request_with_owner(&binding_hash, 11, Some(remote_principal.clone())),
        context.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap_err();
    assert!(format!("{changed_grant:#}").contains("grant changed"));

    let mut remote_caller = context;
    remote_caller.fingerprint = remote_principal;
    remote_caller.authorized_key_class = Some(AuthorizedKeyPrincipalClass::RemotePrincipal);
    remote_caller.authenticated_origin_site_id = Some(format!("site:{}", "c".repeat(64)));
    let error = external_content_import::handle(
        request_with_owner(&binding_hash, 11, Some(remote_caller.fingerprint.clone())),
        remote_caller,
        state,
    )
    .await
    .unwrap_err();
    // Refused by the binding's own rule (another key authorized it), not by
    // the caller's class.
    assert!(
        !format!("{error:#}").contains("local_client configured operator"),
        "{error:#}"
    );
}

#[tokio::test]
async fn binding_reuse_refuses_nonowner_remote_stale_grant_and_byte_overclaims() {
    let (_tmp, _store_owner, state, context, hash, _) = fixture(false);
    for limit in [0, 10, 4097] {
        assert!(
            external_content_import::handle(
                request(&hash, limit),
                context.clone(),
                Arc::clone(&state)
            )
            .await
            .is_err()
        );
    }
    let mut foreign = context.clone();
    foreign.fingerprint = format!("fp:{}", "b".repeat(64));
    assert!(
        external_content_import::handle(request(&hash, 11), foreign, Arc::clone(&state))
            .await
            .is_err()
    );
    // A forwarded remote principal is judged as any key: by the scope its
    // proof holds, not by its class or origin, so it is no case of its own.
    assert!(
        external_content_import::handle(
            request(&"d".repeat(64), 11),
            context.clone(),
            Arc::clone(&state)
        )
        .await
        .is_err()
    );
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("changed grant", &context.scopes),
        "2026-09-07T00:00:01Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap();
    let error = external_content_import::handle(request(&hash, 11), context, state)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("grant changed"));
}

#[tokio::test]
async fn binding_reuse_rejects_lying_payloads_in_both_manifest_tiers() {
    for large_tier in [false, true] {
        let (_tmp, _store_owner, state, context, hash, manifest_hash) = fixture(large_tier);
        let authority = state.state_store.pinned_state_authority().unwrap();
        let cas = authority.cas_store().unwrap();
        let previous =
            ExternalContentBinding::from_value(&cas.get_object(&hash).unwrap().unwrap()).unwrap();
        let guard = authority.acquire_exclusive_guard(true).unwrap();
        let mut manifest = cas.get_object(&manifest_hash).unwrap().unwrap();
        manifest["entries"][0]["size"] = json!(12);
        manifest["total_bytes"] = json!(12);
        let manifest = cas.store_object(&manifest).unwrap();
        let binding = ExternalContentBinding::active(
            manifest,
            previous.manifest_kind,
            previous.consumer,
            previous.target_node_fingerprint,
            previous.authorized_by,
            previous.authorizer_grant_digest,
        )
        .unwrap();
        let hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
        let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
        state
            .state_store
            .with_state_db(|db| {
                db.advance_generic_head_ref(
                    ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                    &binding.binding_subject_id,
                    &hash,
                    None,
                    &signer,
                    &guard,
                )
            })
            .unwrap();
        drop(guard);
        let error = external_content_import::handle(request(&hash, 12), context, state)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("size"));
    }
}

/// Find the binding-epoch file under the test's state root.
fn binding_epoch_file(root: &std::path::Path) -> std::path::PathBuf {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let file_type = entry.file_type().unwrap();
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if entry.file_name() == "external-content-bindings.epoch" {
                return entry.path();
            }
        }
    }
    panic!(
        "no external-content-bindings.epoch under {}",
        root.display()
    );
}

fn overwrite(path: &std::path::Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn release_refuses_a_binding_namespace_at_another_epoch() {
    let (tmp, _store_owner, state, context, binding_hash, _manifest_hash) = fixture(false);
    external_content_import::handle(
        request(&binding_hash, 11),
        context.clone(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let binding = ExternalContentBinding::from_value(
        &authority
            .cas_store()
            .unwrap()
            .get_object(&binding_hash)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let release = || {
        ryeos_app::operator_external_content::release(
            Arc::clone(&state),
            context.clone(),
            ryeos_app::operator_external_content::ReleaseRequest {
                binding_subject_id: binding.binding_subject_id.clone(),
            },
        )
    };

    let epoch_file = binding_epoch_file(tmp.path());
    let current = std::fs::read_to_string(&epoch_file).unwrap();
    let stored: u32 = current.trim().parse().unwrap();
    // Simulated drift: the namespace claims a predecessor epoch.
    overwrite(&epoch_file, &format!("{}\n", stored - 1));
    let error = release().await.unwrap_err();
    assert!(
        format!("{error:#}").contains("explicit reset is required"),
        "{error:#}"
    );

    // Nothing was written: with the epoch restored, the release is a real
    // first release, not an idempotent replay.
    overwrite(&epoch_file, &current);
    let released = release().await.unwrap();
    assert!(!released.idempotent);
}

/// A project-rooted consumer declaring one retained manifest, as the
/// pinned-project materializer would resolve it.
fn project_consumer(manifest_hash: &str) -> ryeos_engine::resolution::ResolutionOutput {
    use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor, TrustClass,
    };
    ResolutionOutput {
        root: ResolvedAncestor {
            requested_id: "test/environment".into(),
            resolved_ref: "config:test/environment".into(),
            source_path: "/fixture/.ryeos/config/test/environment.yaml".into(),
            source_space: ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class: TrustClass::TrustedProject,
            signer_fingerprint: Some("a".repeat(64)),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: String::new(),
            source_content_digest: "b".repeat(64),
            raw_content_digest: "c".repeat(64),
        },
        ancestors: Vec::new(),
        references_edges: Vec::new(),
        referenced_items: Vec::new(),
        step_outputs: Default::default(),
        effective_trust_class: TrustClass::TrustedProject,
        composed: KindComposedView::identity(json!({
            "external_content": [{
                "id":"content", "kind":"tree", "mode":"pinned",
                "digest":manifest_hash, "mount_root":"project", "mount":"content"
            }]
        })),
    }
}

fn project_bindings_request(
    project: &ryeos_state::project_identity::ProjectIdentity,
) -> ryeos_app::operator_external_content::rebind::BindingsRequest {
    serde_json::from_value(json!({
        "consumer_kind": "project_product",
        "project_identity": project.to_string(),
    }))
    .unwrap()
}

/// A selected rebind request: rebind exists only for consumers with product
/// selections. The prior-binding check refuses before any selection is
/// verified.
fn rebind_request(
    prior_binding_hash: &str,
    snapshot_hash: &str,
) -> ryeos_app::operator_external_content::rebind::RebindRequest {
    serde_json::from_value(json!({
        "prior_binding_hash": prior_binding_hash,
        "project_snapshot_hash": snapshot_hash,
        "project_path": "/fixture",
        "product_selections": [{
            "declaration_id": "runtime",
            "witness_hash": "7".repeat(64),
            "witness_source": {"kind": "local_capture"},
            "qualification_hash": null,
            "remote_testimony": null,
        }],
        "product_owner_principal": format!("fp:{}", "8".repeat(64)),
    }))
    .unwrap()
}

#[test]
fn project_bindings_list_one_current_binding_per_project() {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_app::operator_external_content::rebind::project_inventory;

    let (_tmp, _store_owner, state, context, source_binding_hash, manifest_hash) =
        fixture_on(false, test_state::build_test_state_with_bundles());
    let project: ryeos_state::project_identity::ProjectIdentity =
        format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap();
    let bound = publish_binding_for_consumer(
        &state,
        &source_binding_hash,
        ExternalContentConsumerAuthority::project_product(project.clone()),
    );
    let listed = project_inventory(&state, &context, &project_bindings_request(&project)).unwrap();
    assert_eq!(listed.project_identity, project.to_string());
    assert_eq!(listed.bindings.len(), 1);
    let entry = &listed.bindings[0];
    assert_eq!(entry.binding_hash, bound);
    assert_eq!(entry.manifest_hash, manifest_hash);
    assert_eq!(entry.status, "current");
    assert_eq!(entry.consumer.kind, "project_product");
    assert_eq!(
        entry.consumer.project_identity.as_deref(),
        Some(project.to_string().as_str())
    );
    // Another consumer's binding of the same bytes, and another project's
    // listing, are not this project's.
    assert!(
        listed
            .bindings
            .iter()
            .all(|entry| entry.binding_hash != source_binding_hash)
    );
    let other: ryeos_state::project_identity::ProjectIdentity =
        format!("pid:v1:{}/beta", "9".repeat(64)).parse().unwrap();
    assert!(
        project_inventory(&state, &context, &project_bindings_request(&other))
            .unwrap()
            .bindings
            .is_empty()
    );
}

#[test]
fn rebind_refuses_a_project_product_binding_as_not_generation_scoped() {
    use ryeos_app::operator_external_content::rebind::{RebindRefused, prior_binding};

    let (_tmp, _store_owner, state, context, source_binding_hash, _manifest_hash) = fixture(false);
    let bound = publish_binding_for_consumer(
        &state,
        &source_binding_hash,
        ExternalContentConsumerAuthority::project_product(
            format!("pid:v1:{}/alpha", "9".repeat(64)).parse().unwrap(),
        ),
    );
    let error =
        prior_binding(&state, &context, &rebind_request(&bound, &"f".repeat(64))).unwrap_err();
    assert_eq!(
        error.downcast_ref::<RebindRefused>().unwrap().code,
        RebindRefused::NOT_GENERATION_SCOPED
    );
}

#[test]
fn rebind_refuses_an_installed_bundle_binding_as_not_generation_scoped() {
    use ryeos_app::operator_external_content::rebind::{RebindRefused, prior_binding};

    let (_tmp, _store_owner, state, context, source_binding_hash, _manifest_hash) = fixture(false);
    let error = prior_binding(
        &state,
        &context,
        &rebind_request(&source_binding_hash, &"f".repeat(64)),
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<RebindRefused>().unwrap().code,
        RebindRefused::NOT_GENERATION_SCOPED
    );
}
