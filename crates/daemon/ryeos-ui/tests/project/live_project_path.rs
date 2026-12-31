// Who may run a live project at a path (`admit_live_project_path`). The
// operator names any directory the node-internal guard allows. Any other key
// is admitted only at a canonical root an owner it speaks for registered,
// exactly, and every other outcome is one refusal with one body.

use ryeos_app::live_project_path::{LiveProjectPathRefusal, admit_live_project_path};
use ryeos_state::project_identity::ProjectIdentity;
use ryeos_ui::test_support as test_state;

/// Two keys with no registry record: each acts for its own solo principal.
const ALPHA: &str = "fp:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const BETA: &str = "fp:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn principal_of(key: &str) -> ryeos_state::principal_id::PrincipalId {
    ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(key.strip_prefix("fp:").unwrap())
        .unwrap()
        .principal
}

/// A checkout on disk, registered to `key`'s owner under `name`.
fn register_for(
    state: &ryeos_app::state::AppState,
    key: &str,
    name: &str,
) -> (tempfile::TempDir, std::path::PathBuf) {
    let folder = tempfile::TempDir::new().unwrap();
    let canonical = folder.path().canonicalize().unwrap();
    std::fs::create_dir_all(canonical.join(".ryeos")).unwrap();
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        format!("name: {name}\n"),
    )
    .unwrap();
    let identity = ProjectIdentity::new(principal_of(key), name.parse().unwrap());
    ryeos_node::project_registry::register(&ryeos_node::project_registry::RegistrationChange {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"0".repeat(64),
        path: &canonical,
        identity: &identity,
    })
    .expect("register the checkout");
    (folder, canonical)
}

#[test]
fn a_key_is_admitted_at_exactly_the_root_its_owner_registered() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_folder, root) = register_for(&state, ALPHA, "alpha");

    let admitted = admit_live_project_path(&state, ALPHA, false, &root).expect("registered root");
    assert_eq!(admitted.canonical(), root);

    // A symlink to the registered root resolves to it.
    let link_parent = tempfile::TempDir::new().unwrap();
    let link = link_parent.path().join("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    let through_link =
        admit_live_project_path(&state, ALPHA, false, &link).expect("symlink to the root");
    assert_eq!(through_link.canonical(), root);
}

#[test]
fn another_key_a_subdirectory_and_an_ancestor_are_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_folder, root) = register_for(&state, ALPHA, "alpha");
    let inside = root.join("sub");
    std::fs::create_dir_all(&inside).unwrap();
    let parent = root.parent().unwrap().to_owned();

    for (key, path) in [
        (BETA, root.clone()),
        (ALPHA, inside),
        (ALPHA, parent),
        (ALPHA, std::path::PathBuf::from("/")),
    ] {
        let refused = admit_live_project_path(&state, key, false, &path)
            .expect_err(&format!("{key} at {} must be refused", path.display()));
        assert_eq!(refused, LiveProjectPathRefusal::NotRegisteredToCaller);
    }
}

#[test]
fn every_non_operator_failure_is_byte_equal() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_folder, _root) = register_for(&state, ALPHA, "alpha");
    let unregistered = tempfile::TempDir::new().unwrap();
    let app_root = state.config.app_root.canonicalize().unwrap();
    let file = unregistered.path().join("a-file");
    std::fs::write(&file, "x").unwrap();

    let cases = [
        unregistered.path().to_owned(),
        unregistered.path().join("does-not-exist"),
        std::path::PathBuf::from("relative/path"),
        file,
        app_root,
        std::path::PathBuf::from("/nonexistent-root-for-live-project-test"),
    ];
    let mut bodies = std::collections::BTreeSet::new();
    for path in &cases {
        let refused = admit_live_project_path(&state, BETA, false, path)
            .expect_err(&format!("{} must be refused", path.display()));
        bodies.insert(refused.to_string());
    }
    assert_eq!(bodies.len(), 1, "the refusals differ: {bodies:?}");
    assert!(
        bodies
            .iter()
            .next()
            .unwrap()
            .starts_with(ryeos_app::live_project_path::LIVE_PROJECT_NOT_REGISTERED_TO_CALLER)
    );
}

#[test]
fn the_operator_keeps_its_own_answers() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let operator = test_state::local_operator_context(&state, vec!["*".into()]);
    let unregistered = tempfile::TempDir::new().unwrap();

    // Any directory the node-internal guard allows, registered or not.
    let admitted =
        admit_live_project_path(&state, &operator.fingerprint, true, unregistered.path())
            .expect("the operator names an unregistered directory");
    assert_eq!(
        admitted.canonical(),
        unregistered.path().canonicalize().unwrap()
    );

    let app_root = state.config.app_root.canonicalize().unwrap();
    assert!(matches!(
        admit_live_project_path(&state, &operator.fingerprint, true, &app_root),
        Err(LiveProjectPathRefusal::NodeInternal(_))
    ));
    assert!(matches!(
        admit_live_project_path(
            &state,
            &operator.fingerprint,
            true,
            &unregistered.path().join("missing")
        ),
        Err(LiveProjectPathRefusal::BadPath(_))
    ));
    assert!(matches!(
        admit_live_project_path(&state, &operator.fingerprint, true, "relative".as_ref()),
        Err(LiveProjectPathRefusal::BadPath(_))
    ));
}

/// A call the gate admitted with `entry` at `target`, for `capability`, by a
/// key of BETA.
fn call_judged_at(
    state: &ryeos_app::state::AppState,
    capability: &str,
    entry: ryeos_runtime::grant_check::GrantEntry,
    target: &ryeos_runtime::grant_check::Target,
) -> ryeos_app::handler_context::HandlerContext {
    let grant = ryeos_runtime::grant_check::CallerGrant {
        identity: Some(principal_of(BETA)),
        entries: vec![entry],
    };
    let proof = state
        .authorizer
        .check(
            &grant,
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(capability),
            target,
        )
        .expect("the gate admits the call at its own target");
    ryeos_app::handler_context::HandlerContext::new(BETA.to_owned(), Vec::new(), true)
        .with_caller_grant(Some(grant))
        .with_gate_proof(proof)
}

fn named_alpha(capability: &str, resources: Vec<String>) -> ryeos_runtime::grant_check::GrantEntry {
    ryeos_runtime::grant_check::GrantEntry {
        capability: capability.to_owned(),
        scope: ryeos_runtime::grant_check::Scope::NamedOwners(vec![principal_of(ALPHA)]),
        resources: Some(resources),
        conditions: ryeos_runtime::grant_check::Judged::Met,
        source: ryeos_runtime::grant_check::EntrySource::Direct,
    }
}

#[test]
fn another_identitys_checkout_is_admitted_only_where_the_grant_narrows_to_it() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_folder, root) = register_for(&state, ALPHA, "alpha");
    let root_id = root.to_str().unwrap().to_owned();
    let capability = "ryeos.execute.service.threads/input";

    // A grant at ALPHA narrowed to one of its threads reaches that thread,
    // and none of ALPHA's checkouts.
    let at_thread = ryeos_runtime::grant_check::Target {
        owner: ryeos_runtime::grant_check::Owner::Known(principal_of(ALPHA)),
        resource: Some("T-alpha".to_owned()),
    };
    let ctx = call_judged_at(
        &state,
        capability,
        named_alpha(capability, vec!["T-alpha".to_owned()]),
        &at_thread,
    );
    assert!(
        ryeos_app::live_project_path::admit_handler_live_path(&state, &ctx, &root).is_err(),
        "a grant narrowed to a thread does not reach its owner's checkouts",
    );

    // The same grant narrowed to the checkout reaches it.
    let at_checkout = ryeos_runtime::grant_check::Target {
        owner: ryeos_runtime::grant_check::Owner::Known(principal_of(ALPHA)),
        resource: Some(root_id.clone()),
    };
    let ctx = call_judged_at(
        &state,
        capability,
        named_alpha(capability, vec![root_id]),
        &at_checkout,
    );
    let admitted = ryeos_app::live_project_path::admit_handler_live_path(&state, &ctx, &root)
        .expect("a grant narrowed to the checkout reaches it");
    assert_eq!(admitted.canonical(), root);
}

/// A capability-free call (the gate judged no capability, so there is no
/// proof) by BETA whose grant holds live project reads at `scope`.
fn capability_free_call(
    scope: ryeos_runtime::grant_check::Scope,
) -> ryeos_app::handler_context::HandlerContext {
    let grant = ryeos_runtime::grant_check::CallerGrant {
        identity: Some(principal_of(BETA)),
        entries: vec![ryeos_runtime::grant_check::GrantEntry {
            capability: ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY.to_owned(),
            scope,
            resources: None,
            conditions: ryeos_runtime::grant_check::Judged::Met,
            source: ryeos_runtime::grant_check::EntrySource::Direct,
        }],
    };
    // A context carries the names of its grant's unnarrowed scope-any
    // entries as its scopes, as admission writes them.
    let scopes = grant.unnarrowed_names();
    ryeos_app::handler_context::HandlerContext::new(BETA.to_owned(), scopes, true)
        .with_caller_grant(Some(grant))
}

#[test]
fn a_capability_free_path_read_reaches_other_directories_only_at_scope_any() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_folder, own_root) = register_for(&state, BETA, "beta");
    let unregistered = tempfile::TempDir::new().unwrap();

    let own = capability_free_call(ryeos_runtime::grant_check::Scope::Own);
    assert!(
        ryeos_app::live_project_path::admit_handler_live_path(&state, &own, unregistered.path())
            .is_err(),
        "live project reads at scope own do not reach an unregistered directory"
    );
    let admitted = ryeos_app::live_project_path::admit_handler_live_path(&state, &own, &own_root)
        .expect("the caller's own registered checkout is reached");
    assert_eq!(admitted.canonical(), own_root);

    let any = capability_free_call(ryeos_runtime::grant_check::Scope::Any);
    ryeos_app::live_project_path::admit_handler_live_path(&state, &any, unregistered.path())
        .expect("live project reads at scope any reach an unregistered directory");
}
