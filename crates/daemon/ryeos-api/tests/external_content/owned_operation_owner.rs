//! The owner of a durable external-content operation is judged by its own
//! live grant for the capability of the operation's kind: a key that is
//! neither the configured operator key nor an operator signer owns while its
//! grant holds that capability, and stops owning when it no longer does.

use ryeos_api::test_support as test_state;

use base64::Engine as _;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::owned_operation::{OwnedOperation, owner_authority, owner_grant_digest};
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{NodeIdentity, WildcardPolicy};

const LAUNCH: &str = "ryeos.execute.service.external-content/launch-product-qualification";
const PRODUCT: &str = "ryeos.execute.service.external-content/product";

/// Write `key`'s local-client grant with exactly `scopes`, replacing any
/// grant it held, and return the new grant file's digest.
fn grant(state: &AppState, key: &NodeIdentity, scopes: &[&str]) -> String {
    let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &state.config.authorized_keys_dir,
        key.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(key.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("owned operation owner", &scopes),
        "2026-09-07T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &state.identity,
        WildcardPolicy::Reject,
        false,
        None,
        false,
    )
    .unwrap();
    ryeos_node_runtime::identity::load_verified_authorized_key(
        key.fingerprint(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap()
    .source_file_hash
}

fn refusal(error: &anyhow::Error) -> (String, u16) {
    let Some(HandlerError::Structured { code, status, .. }) = error.downcast_ref::<HandlerError>()
    else {
        panic!("a typed refusal: {error:#}");
    };
    (code.clone(), *status)
}

#[test]
fn a_key_that_is_no_operator_owns_by_its_live_grant_and_stops_when_it_loses_the_capability() {
    let (directory, _store_owner, state) = test_state::build_test_state();
    let key = NodeIdentity::create(&directory.path().join("owner.pem")).unwrap();
    assert!(!ryeos_app::operator_authority::is_operator_key(
        &state.config.app_root,
        &state.engine.trust_store,
        &key.principal_id()
    ));

    // Bound: the digest an operation records is the grant file's digest.
    let bound = grant(&state, &key, &[LAUNCH, PRODUCT]);
    assert_eq!(
        owner_grant_digest(
            &state,
            key.fingerprint(),
            OwnedOperation::ProductQualification
        )
        .unwrap(),
        bound
    );
    // Resumed with the grant unchanged: the same digest, so the operation's
    // own comparison holds.
    assert_eq!(
        owner_grant_digest(
            &state,
            key.fingerprint(),
            OwnedOperation::ProductQualification
        )
        .unwrap(),
        bound
    );
    let owner = owner_authority(&state, &key.principal_id(), OwnedOperation::ProductOwner).unwrap();
    assert_eq!(owner.owner_principal, key.principal_id());
    assert_eq!(owner.grant_digest, bound);

    // The grant changes and drops the capability: the kind that needs it is
    // refused with the one check's own code; a kind it still holds answers
    // the new digest, which the operation's comparison refuses.
    let narrowed = grant(&state, &key, &[PRODUCT]);
    assert_ne!(narrowed, bound);
    let error = owner_grant_digest(
        &state,
        key.fingerprint(),
        OwnedOperation::ProductQualification,
    )
    .unwrap_err();
    let (code, status) = refusal(&error);
    assert_eq!(status, 403, "{error:#}");
    assert_ne!(code, "operator_key_required", "{error:#}");
    assert!(format!("{error:#}").contains(LAUNCH), "{error:#}");
    assert_eq!(
        owner_grant_digest(&state, key.fingerprint(), OwnedOperation::ProductOwner).unwrap(),
        narrowed
    );
}

#[test]
fn an_owner_whose_grant_is_gone_or_unreadable_is_never_admitted() {
    let (directory, _store_owner, state) = test_state::build_test_state();
    let key = NodeIdentity::create(&directory.path().join("owner.pem")).unwrap();
    grant(&state, &key, &[LAUNCH]);
    let file = state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", key.fingerprint()));

    std::fs::write(&file, b"not a grant").unwrap();
    assert!(
        owner_grant_digest(
            &state,
            key.fingerprint(),
            OwnedOperation::ProductQualification
        )
        .is_err()
    );

    std::fs::remove_file(&file).unwrap();
    let error = owner_grant_digest(
        &state,
        key.fingerprint(),
        OwnedOperation::ProductQualification,
    )
    .unwrap_err();
    assert_eq!(refusal(&error).1, 403, "{error:#}");
}

/// Every kind: a key whose grant holds exactly the kind's capability owns,
/// and a key whose grant holds every other kind's capability but not this
/// one is refused with the one check's code.
#[test]
fn each_kind_admits_its_holder_and_refuses_a_key_without_its_capability() {
    let kinds = [
        OwnedOperation::ManagedActivation,
        OwnedOperation::ProductQualification,
        OwnedOperation::ContentQualification,
        OwnedOperation::ProductOwner,
        OwnedOperation::ProductCapture,
        OwnedOperation::GuestOwnerMaterialization,
    ];
    let (directory, _store_owner, state) = test_state::build_test_state();
    for (index, kind) in kinds.into_iter().enumerate() {
        let holder =
            NodeIdentity::create(&directory.path().join(format!("holder-{index}.pem"))).unwrap();
        let digest = grant(&state, &holder, &[kind.capability()]);
        assert_eq!(
            owner_grant_digest(&state, holder.fingerprint(), kind).unwrap(),
            digest,
            "{kind:?}"
        );
        let others: Vec<&str> = kinds
            .iter()
            .filter(|other| **other != kind)
            .map(|other| other.capability())
            .collect();
        let stranger =
            NodeIdentity::create(&directory.path().join(format!("stranger-{index}.pem"))).unwrap();
        grant(&state, &stranger, &others);
        let error = owner_authority(&state, &stranger.principal_id(), kind).unwrap_err();
        let (code, status) = refusal(&error);
        assert_eq!(status, 403, "{kind:?}: {error:#}");
        assert_ne!(code, "operator_key_required", "{kind:?}: {error:#}");
    }
}
