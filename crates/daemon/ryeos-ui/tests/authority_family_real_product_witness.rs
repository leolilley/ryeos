//! A real published product witness judged at the identity that owns it,
//! through the real `/execute` route, and a stage accepted for its holder.
//!
//! The witness is node-signed and held by the node, planted for one key (A).
//! A scope-own caller of another identity is answered as for a hash the node
//! does not hold, in code and body; a scope-any caller of that identity is
//! admitted; A's own key is admitted. A scope-any key of another identity that
//! accepts A's stage leaves the accepted product, its witness owner and the
//! stage with A. An offer that names another identity's stage is refused as
//! for a stage that does not exist, whether its own witness is stored or not,
//! and leaves the stage as it was.

use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_api::test_support::product_witness_fixtures::plant_product_witness;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const IMPORT: &str = "external-content/import-retained-product";
const ROOT: &str = "T-00000000-0000-0000-0000-000000000001";
const TERMINAL: &str = "T-00000000-0000-0000-0000-000000000002";
const ROOT_B: &str = "T-00000000-0000-0000-0000-000000000003";
const TERMINAL_B: &str = "T-00000000-0000-0000-0000-000000000004";
const ORIGIN: &str = "site:real-witness-origin";

/// Stack for the test's calls: a debug build's handler futures overflow the
/// default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Real {
    state: AppState,
    /// The key the witness belongs to.
    a: Ed25519SigningKey,
    /// Keys of other identities: scope own, scope any, and no capability.
    own: Ed25519SigningKey,
    any: Ed25519SigningKey,
    none: Ed25519SigningKey,
    witness_hash: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Real {
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (a, own, any, none) = (key(0xe1), key(0xe2), key(0xe3), key(0xe4));
    let witness = plant_product_witness(&state, &format!("fp:{}", fingerprint(&a)), ROOT, TERMINAL);
    let caps = vec![format!("ryeos.execute.service.{IMPORT}")];
    scoped_grant_until(&state, &a, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &own, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);
    Real {
        state,
        a,
        own,
        any,
        none,
        witness_hash: witness.witness_hash,
        _owner,
        _tmp,
    }
}

fn import_params(witness_hash: &str) -> Value {
    json!({
        "witness_hash": witness_hash,
        "witness_source": {"kind": "local_capture"},
        "maximum_bytes": 4096,
    })
}

async fn cell(api: &ApiState, signer: &Ed25519SigningKey, hash: &str) -> (String, String) {
    let body = request_body(IMPORT, import_params(hash), None);
    let answer = call(api, Some(signer), None, &body).await;
    println!("{} {hash}: {}: {}", fingerprint(signer), answer.0, answer.1);
    answer
}

async fn check_the_route() {
    let real = plant();
    let (witness_hash, a, own, any, none) = (
        real.witness_hash.clone(),
        real.a.clone(),
        real.own.clone(),
        real.any.clone(),
        real.none.clone(),
    );
    let api = api_state(real.state);
    let absent = "e".repeat(64);

    assert_eq!(
        cell(&api, &none, &witness_hash).await.0,
        "refuse:missing_required_capability",
        "a caller with no capability is refused by the gate",
    );
    // Another identity at scope own: the whole answer, code and body, is the
    // one an absent hash gets.
    let hidden = cell(&api, &own, &witness_hash).await;
    assert_eq!(hidden.0, "stopped:not_found");
    assert_eq!(
        hidden,
        cell(&api, &own, &absent).await,
        "a witness another identity owns answers exactly as an absent one"
    );
    // Scope any reaches the handler, and so does the key the witness is A's.
    for (name, signer) in [("scope any", &any), ("the owner's key", &a)] {
        let (answer, detail) = cell(&api, signer, &witness_hash).await;
        assert!(
            !answer.starts_with("refuse:") && answer != "stopped:not_found",
            "{name} is admitted to the witness: {answer}: {detail}"
        );
    }
}

#[test]
fn another_identitys_real_witness_answers_as_absent_to_a_scope_own_caller() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_route())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

/// The node's own key pinned as the remote at `ORIGIN`, so an admission the
/// node signs stands in for one imported from that origin.
fn pin_origin(state: &AppState) {
    use base64::Engine as _;
    use ryeos_api::remote::config::{PinSource, Reachability, RemoteConfig, write_remote_pin};
    write_remote_pin(
        &state.config.app_root,
        state.identity.signing_key(),
        &RemoteConfig {
            name: "origin".to_owned(),
            url: None,
            reachability: Reachability::InboundOnly,
            principal_id: state.identity.principal_id(),
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD
                    .encode(state.identity.verifying_key().raw_bytes())
            ),
            site_id: ORIGIN.to_owned(),
            vault_fingerprint: "sha256:vault".to_owned(),
            ingest_ignore: None,
            project_bindings: Default::default(),
        },
        PinSource::DescriptorWithoutContact,
        None,
    )
    .unwrap();
}

/// The generic origin admission of `witness_hash`, signed by this node.
fn origin_admission(state: &AppState, witness_hash: &str) -> String {
    use ryeos_node_runtime::node_policy::sections::object_closure::NodeObjectClosurePolicy;
    let limits = state
        .node_policy
        .require::<NodeObjectClosurePolicy>()
        .unwrap()
        .closure_limits()
        .unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let mut request = ryeos_state::AdmissionRequest::accepted(
        witness_hash.to_owned(),
        ryeos_state::admission::LOCAL_ADMISSION_POLICY,
    );
    request.limits = limits;
    state
        .state_store
        .with_state_db(|db| {
            ryeos_state::admit_root(
                db,
                &request,
                &signer,
                state.identity.verifying_key(),
                &guard,
            )
        })
        .unwrap()
        .attestation_hash
}

async fn check_the_accept() {
    use ryeos_api::handlers::external_content_product_accept::{Request, handle};
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (a, b) = (key(0xe1), key(0xe3));
    let holder = fingerprint(&a);
    let witness = plant_product_witness(&state, &format!("fp:{holder}"), ROOT, TERMINAL);
    pin_origin(&state);
    let admission = origin_admission(&state, &witness.witness_hash);
    // A holds a stage offered for this witness and admission.
    let digest = lillux::sha256_hex(
        lillux::canonical_json(&json!({
            "kind": "product-push",
            "witness_hash": witness.witness_hash,
            "origin_admission_hash": admission,
            "owner_principal": holder,
        }))
        .unwrap()
        .as_bytes(),
    );
    let staging_id = {
        let authority = state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let publication =
            ryeos_state::DurableCasPublicationKey::external_content_import(&digest).unwrap();
        authority
            .require_recovery()
            .unwrap()
            .begin_durable_cas_upload_admitted(&guard, &holder, "test-import", &publication, None)
            .unwrap()
            .staging_id()
            .to_owned()
    };
    let state = Arc::new(state);
    let owner_of = |hash: &str| {
        ryeos_app::operator_external_content::product_witness_key(&state, hash).unwrap()
    };
    assert_eq!(
        owner_of(&witness.witness_hash),
        Some(format!("fp:{holder}"))
    );

    // B holds a key of another identity and acts for A's stage (scope any).
    let caller = HandlerContext::new_with_authority(
        format!("fp:{}", fingerprint(&b)),
        Vec::new(),
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(ORIGIN.to_owned()),
    );
    let accepted = handle(
        Request {
            staging_id: staging_id.clone(),
            witness_hash: witness.witness_hash.clone(),
            origin_admission_hash: admission,
            maximum_bytes: 4096,
        },
        caller,
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let acceptance = accepted["acceptance_hash"].as_str().unwrap().to_owned();

    // The product, the stage and the settlement's owner are all A's: a later
    // call that names the acceptance's stage is judged at this owner.
    assert_eq!(accepted["witness_hash"], witness.witness_hash.as_str());
    assert_eq!(accepted["manifest_hash"], witness.manifest_hash.as_str());
    assert_eq!(
        owner_of(&witness.witness_hash),
        Some(format!("fp:{holder}"))
    );
    assert_eq!(
        ryeos_app::operator_external_content::upload_stage_key(&state, &staging_id).unwrap(),
        Some(format!("fp:{holder}")),
    );
    let pinned = state.state_store.pinned_state_authority().unwrap();
    assert_eq!(
        pinned
            .require_recovery()
            .unwrap()
            .durable_cas_upload_owner(&staging_id)
            .unwrap(),
        Some(holder.clone()),
    );
    let guard = pinned.acquire_shared_guard().unwrap();
    let stage = pinned
        .require_recovery()
        .unwrap()
        .open_durable_cas_upload_admitted(&guard, &staging_id, &holder)
        .unwrap();
    assert_eq!(stage.admitted_target_hash(), Some(acceptance.as_str()));
    drop((stage, guard));
}

#[test]
fn a_scope_any_key_of_another_identity_accepts_a_stage_for_the_identity_that_holds_it() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_accept())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

/// The origin admission record of `witness_hash`, signed by this node, whose
/// key `pin_origin` made the origin's.
fn offered_admission(state: &AppState, witness_hash: &str) -> (String, Value) {
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    let attestation = ryeos_state::Attestation::unsigned(
        witness_hash.to_owned(),
        "accepted".to_owned(),
        ryeos_state::admission::LOCAL_ADMISSION_POLICY.to_owned(),
        "2026-10-22T00:00:00Z".to_owned(),
        None,
        json!({}),
    )
    .sign(&signer)
    .unwrap();
    let value = attestation.to_value();
    let hash = lillux::sha256_hex(lillux::canonical_json(&value).unwrap().as_bytes());
    let record = json!({
        "attestation_hash": hash,
        "subject_hash": witness_hash,
        "policy": ryeos_state::admission::LOCAL_ADMISSION_POLICY,
        "claim": "accepted",
        "issuer": format!("fp:{}", lillux::crypto::fingerprint(state.identity.verifying_key())),
        "issued_at": "2026-10-22T00:00:00Z",
        "expires_at": null,
        "head_ref_path": null,
        "indexed_at": "2026-10-22T00:00:01Z",
        "state": "accepted",
        "attestation": value,
    });
    (hash, record)
}

/// A stage held by `holder` for `witness_hash` offered with `admission`, as
/// the offer handler's own contract names it.
fn begin_stage(state: &AppState, holder: &str, witness_hash: &str, admission: &str) -> String {
    let digest = lillux::sha256_hex(
        lillux::canonical_json(&json!({
            "kind": "product-push",
            "witness_hash": witness_hash,
            "origin_admission_hash": admission,
            "owner_principal": holder,
        }))
        .unwrap()
        .as_bytes(),
    );
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let publication =
        ryeos_state::DurableCasPublicationKey::external_content_import(&digest).unwrap();
    authority
        .require_recovery()
        .unwrap()
        .begin_durable_cas_upload_admitted(&guard, holder, "product-offer", &publication, None)
        .unwrap()
        .staging_id()
        .to_owned()
}

async fn offer(
    state: &Arc<AppState>,
    by: &Ed25519SigningKey,
    witness_hash: &str,
    staging_id: &str,
) -> anyhow::Result<Value> {
    use ryeos_api::handlers::external_content_product_offer::{Request, handle};
    let (admission, record) = offered_admission(state, witness_hash);
    let caller = HandlerContext::new_with_authority(
        format!("fp:{}", fingerprint(by)),
        Vec::new(),
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(ORIGIN.to_owned()),
    );
    handle(
        Request {
            witness_hash: witness_hash.to_owned(),
            origin_admission_hash: admission,
            maximum_bytes: 4096,
            origin_admission: record,
            objects: Vec::new(),
            staging_id: Some(staging_id.to_owned()),
        },
        caller,
        Arc::clone(state),
    )
    .await
}

fn assert_absent_stage(refused: &anyhow::Error) {
    let text = format!("{refused:#}");
    assert!(text.contains("no such upload stage"), "{text}");
}

async fn check_the_offer() {
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a2, b) = (key(0xe1), key(0xe2), key(0xe3));
    let (c, c2) = (key(0xe4), key(0xe5));
    let (holder, other) = (fingerprint(&a), fingerprint(&b));
    // A's second key acts for A's identity; B is its own identity.
    let engine = Arc::make_mut(&mut state.engine);
    engine.trust_store = engine
        .trust_store
        .clone()
        .with_pinned_record_for_tests(ryeos_engine::trust::principal_pin_for_tests(&a, &[&a2]))
        .with_pinned_record_for_tests(ryeos_engine::trust::principal_pin_for_tests(&b, &[]))
        .with_pinned_record_for_tests(ryeos_engine::trust::principal_pin_with_events_for_tests(
            &c,
            &[&c2],
            &[(ryeos_engine::trust::PrincipalEventKind::RevokeKey, &c2)],
        ));
    let witness_a = plant_product_witness(&state, &format!("fp:{holder}"), ROOT, TERMINAL);
    let witness_b = plant_product_witness(&state, &format!("fp:{other}"), ROOT_B, TERMINAL_B);
    assert_ne!(witness_a.witness_hash, witness_b.witness_hash);
    pin_origin(&state);
    let state = Arc::new(state);
    let (admission_a, _) = offered_admission(&state, &witness_a.witness_hash);
    let unstored = "c".repeat(64);

    // A holds a stage for its own witness. B, naming it with B's own stored
    // witness and with one the node does not hold, reaches nothing.
    let staging_id = begin_stage(&state, &holder, &witness_a.witness_hash, &admission_a);
    for witness_hash in [witness_b.witness_hash.clone(), unstored.clone()] {
        let refused = offer(&state, &b, &witness_hash, &staging_id)
            .await
            .expect_err("another identity's stage is not B's to continue");
        assert_absent_stage(&refused);
    }

    // B holds a stage begun when the witness was not stored; the witness is
    // A's now, so B's continuation is refused as for a stage that does not
    // exist and discloses nothing of A's. The stage stays B's to clear: the
    // retirement of unused stages reaches it.
    let stranded = begin_stage(&state, &other, &witness_a.witness_hash, &admission_a);
    let refused = offer(&state, &b, &witness_a.witness_hash, &stranded)
        .await
        .expect_err("a witness stored for another identity strands the stage");
    assert_absent_stage(&refused);
    assert!(!format!("{refused:#}").contains(&holder));

    // A stage whose holder key was revoked is answered to a stranger as a
    // stage that does not exist, not as a refusal about the key.
    let revoked = begin_stage(
        &state,
        &fingerprint(&c2),
        &witness_b.witness_hash,
        &offered_admission(&state, &witness_b.witness_hash).0,
    );
    let refused = offer(&state, &b, &witness_b.witness_hash, &revoked)
        .await
        .expect_err("a stage held by a revoked key is nobody's to continue");
    assert_absent_stage(&refused);

    // The stage is A's, open and unsettled, and A's second key, which acts
    // for A's identity, continues it.
    let pinned = state.state_store.pinned_state_authority().unwrap();
    assert_eq!(
        pinned
            .require_recovery()
            .unwrap()
            .durable_cas_upload_owner(&staging_id)
            .unwrap(),
        Some(holder.clone()),
    );
    let continued = offer(&state, &a2, &witness_a.witness_hash, &staging_id)
        .await
        .expect("a second key of the holder's identity continues its stage");
    assert_eq!(continued["staging_id"], staging_id.as_str());
    let guard = pinned.acquire_shared_guard().unwrap();
    let stage = pinned
        .require_recovery()
        .unwrap()
        .open_durable_cas_upload_admitted(&guard, &staging_id, &holder)
        .unwrap();
    assert_eq!(stage.admitted_target_hash(), None);
    drop((stage, guard));

    // Retiring unused stages reaches B's stranded stage.
    let guard = pinned.acquire_exclusive_guard(true).unwrap();
    let retired = pinned
        .require_recovery()
        .unwrap()
        .retire_durable_cas_uploads_created_before("2999-01-01T00:00:00Z", &guard)
        .unwrap();
    assert!(retired >= 1);
    drop(guard);
    assert_eq!(
        pinned
            .require_recovery()
            .unwrap()
            .durable_cas_upload_owner(&stranded)
            .unwrap(),
        None,
    );
}

#[test]
fn an_offer_that_names_another_identitys_stage_reaches_nothing_whatever_witness_it_carries() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_offer())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
