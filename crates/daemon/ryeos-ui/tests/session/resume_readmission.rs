// A resumed live-root run re-admits its project root through the admission a
// launch of that path goes through, for the key that requested the run, at the
// node's time now. A revoked or retired key, a key whose grant does not hold
// live project reads at scope any naming an unregistered directory (an
// operator-role signer or a device key the record adds included) and an
// unregistered checkout each end the run with the typed refusal. Grant scope
// shapes are in authority_family_projects.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ryeos_app::state::AppState;
use ryeos_engine::contracts::{EffectivePrincipal, Principal};
use ryeos_engine::trust::{
    SignerRecord, SignerRole, SignerScope, SignerStatus, TrustEvent, TrustEventKind, TrustStore,
    compute_fingerprint,
};
use ryeos_executor::execution::runner::{RESUME_PROJECT_NOT_ADMITTED, readmit_live_project};
use ryeos_state::project_identity::ProjectIdentity;
use ryeos_ui::test_support as test_state;

fn requested_by(key: &str) -> EffectivePrincipal {
    EffectivePrincipal::Local(Principal {
        fingerprint: key.to_owned(),
        scopes: vec!["*".to_owned()],
    })
}

fn key_of(seed: u8) -> (lillux::crypto::Ed25519SigningKey, String) {
    let signing = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let fingerprint = compute_fingerprint(&signing.public_key());
    (signing, fingerprint)
}

fn record(key: &lillux::crypto::Ed25519SigningKey, status: SignerStatus) -> SignerRecord {
    SignerRecord::new(
        &key.public_key(),
        "resume-readmission-test",
        SignerRole::ProjectAuthor,
        SignerScope::authoring_default(),
        status,
    )
}

/// A checkout on disk, registered to the owner `key_fingerprint` (bare hex)
/// roots as a solo principal.
fn register_for(
    state: &AppState,
    key_fingerprint: &str,
    name: &str,
) -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::TempDir::new().unwrap();
    let canonical = folder.path().canonicalize().unwrap();
    std::fs::create_dir_all(canonical.join(".ryeos")).unwrap();
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        format!("name: {name}\n"),
    )
    .unwrap();
    let owner = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(key_fingerprint)
        .unwrap()
        .principal;
    let identity = ProjectIdentity::new(owner, name.parse().unwrap());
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

fn set_trust(state: &mut AppState, trust: TrustStore) {
    state.engine = Arc::new((*state.engine).clone().with_trust_store(trust));
}

fn refused(state: &AppState, key: &str, root: &Path) -> String {
    let refusal = readmit_live_project(state, &requested_by(key), root)
        .expect_err("the run's project root must be refused");
    refusal.to_string()
}

#[test]
fn everything_unchanged_is_admitted_and_an_unregistered_checkout_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_signing, fingerprint) = key_of(11);
    let key = format!("fp:{fingerprint}");
    let (_folder, root) = register_for(&state, &fingerprint, "alpha");
    readmit_live_project(&state, &requested_by(&key), &root).expect("unchanged run is admitted");

    let unregistered = tempfile::TempDir::new().unwrap();
    let text = refused(&state, &key, unregistered.path());
    assert!(text.starts_with(RESUME_PROJECT_NOT_ADMITTED), "{text}");
}

#[test]
fn a_revoked_key_is_refused() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let (revoked, revoked_fp) = key_of(12);
    let (active, active_fp) = key_of(13);
    let trust = TrustStore::from_registry(
        lillux::crypto::Ed25519SigningKey::from_seed(&[1u8; 32]).public_key(),
        vec![
            record(&revoked, SignerStatus::Revoked),
            record(&active, SignerStatus::Active),
        ],
    )
    .unwrap()
    .with_succession_chain(&[]);
    set_trust(&mut state, trust);
    let (_revoked_folder, revoked_root) = register_for(&state, &revoked_fp, "revoked");
    let (_active_folder, active_root) = register_for(&state, &active_fp, "active");

    readmit_live_project(
        &state,
        &requested_by(&format!("fp:{active_fp}")),
        &active_root,
    )
    .expect("an active key at its own checkout is admitted");
    let text = refused(&state, &format!("fp:{revoked_fp}"), &revoked_root);
    assert!(text.starts_with(RESUME_PROJECT_NOT_ADMITTED), "{text}");
}

#[test]
fn a_retired_key_is_refused_while_its_successor_keeps_the_checkout() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let (retired, retired_fp) = key_of(14);
    let (successor, successor_fp) = key_of(15);
    let succeeded = TrustEvent {
        schema: "x".into(),
        seq: 1,
        previous: None,
        kind: TrustEventKind::Succeeded,
        signer: successor_fp.clone(),
        record_digest: String::new(),
        request_digest: String::new(),
        operator: String::new(),
        predecessor: Some(retired_fp.clone()),
    };
    let trust = TrustStore::from_registry(
        lillux::crypto::Ed25519SigningKey::from_seed(&[1u8; 32]).public_key(),
        vec![
            record(&retired, SignerStatus::Retired),
            record(&successor, SignerStatus::Active),
        ],
    )
    .unwrap()
    .with_succession_chain(std::slice::from_ref(&succeeded));
    set_trust(&mut state, trust);
    let (_folder, root) = register_for(&state, &retired_fp, "rotated");

    readmit_live_project(&state, &requested_by(&format!("fp:{successor_fp}")), &root)
        .expect("the successor speaks for the registered owner");
    let text = refused(&state, &format!("fp:{retired_fp}"), &root);
    assert!(text.starts_with(RESUME_PROJECT_NOT_ADMITTED), "{text}");
}

#[test]
fn a_key_without_a_scope_any_grant_naming_an_unregistered_directory_is_refused() {
    let (_tmp, _owner, mut state) = test_state::build_test_state();
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[17u8; 32]);
    let retired = lillux::crypto::Ed25519SigningKey::from_seed(&[18u8; 32]);
    let signer_key = ryeos_api::test_support::add_operator_role_signer(
        &mut state,
        &signer,
        SignerStatus::Active,
    );
    let retired_key = ryeos_api::test_support::add_operator_role_signer(
        &mut state,
        &retired,
        SignerStatus::Retired,
    );
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[16u8; 32]);
    let added_key = ryeos_api::test_support::add_key_to_operator_record(&mut state, &added);

    let unregistered = tempfile::TempDir::new().unwrap();
    for (label, key) in [
        ("an active operator-role signer with no grant", &signer_key),
        ("a key the operator's principal record adds", &added_key),
        ("a retired operator signer", &retired_key),
    ] {
        let text = refused(&state, key, unregistered.path());
        assert!(
            text.starts_with(RESUME_PROJECT_NOT_ADMITTED),
            "{label}: {text}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_confined_launch_is_readmitted_by_its_workspace_and_never_by_a_registration() {
    use ryeos_executor::execution::runner::readmit_live_admission;
    let (_tmp, _owner, state) = test_state::build_test_state();
    let (_signing, fingerprint) = key_of(21);
    let key = requested_by(&format!("fp:{fingerprint}"));
    let workspace = tempfile::TempDir::new().unwrap();
    let workspace_root = workspace.path().canonicalize().unwrap();
    let project = workspace_root.join("checkout");
    std::fs::create_dir_all(&project).unwrap();

    // Nothing registers this folder to the key, and the confined walk
    // admits it against the workspace the launch was sealed with.
    readmit_live_admission(&state, &key, Some(&workspace_root), &project)
        .expect("a confined launch is readmitted by its workspace");
    // The same folder with no recorded workspace goes through registration,
    // which refuses it: there is no fallback from one to the other.
    let refusal = readmit_live_admission(&state, &key, None, &project).unwrap_err();
    assert!(
        refusal.to_string().starts_with(RESUME_PROJECT_NOT_ADMITTED),
        "{refusal}"
    );

    // A root outside the sealed workspace is refused by the walk.
    let elsewhere = tempfile::TempDir::new().unwrap();
    let text = readmit_live_admission(&state, &key, Some(&workspace_root), elsewhere.path())
        .unwrap_err()
        .to_string();
    assert!(text.contains("live_path_outside_workspace"), "{text}");

    // A link put where the checkout was is refused too, and nothing is
    // written through it.
    let target = elsewhere.path().join("other");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::remove_dir(&project).unwrap();
    std::os::unix::fs::symlink(&target, &project).unwrap();
    let text = readmit_live_admission(&state, &key, Some(&workspace_root), &project)
        .unwrap_err()
        .to_string();
    assert!(text.contains("live_path_outside_workspace"), "{text}");
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}
