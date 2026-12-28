//! An enrolled key holds only what its owner holds now: the role it names,
//! cut to the owner's holdings at every request, and the enrolment itself
//! judged by the same check.

use super::tests::{
    Node, SCOPE, add_to_record_for_bound_tests, caller, fingerprint, grant_of, key,
    listed_role_terms, node, plant_role, request,
};
use super::*;
use ryeos_app::launch_authority::{
    LaunchInputs, enrolment_bound_by, grant_live_holdings, judge_launch,
};
use ryeos_runtime::grant_check::Owner;

const LISTED_ROLE: &str = "enrolled";
const WIDER: &str = "ryeos.execute.service.vault/get";
const OTHER: &str = "ryeos.execute.service.trust/list";

/// The owner's grant rewritten to hold exactly `capabilities`.
fn owner_holds(node: &Node, capabilities: &[&str]) {
    let state = &node.state;
    let fingerprint = node.operator.fingerprint().to_owned();
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"));
    std::fs::remove_file(&path).unwrap();
    let owner: ryeos_node_runtime::grant_body::PrincipalId = node.owner.parse().unwrap();
    let capabilities: Vec<String> = capabilities.iter().map(|name| (*name).to_owned()).collect();
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD
            .encode(node.operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::direct_any(owner, "operator", &capabilities),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: AuthorizedBy::principal_request(&fingerprint, None),
            issued: ryeos_node_runtime::identity::Issuance::genesis(
                ryeos_node_runtime::grant_body::test_identity(),
            ),
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

/// Whether a request by the enrolled key for `capability` is admitted now.
fn admitted(node: &Node, laptop: &lillux::crypto::Ed25519SigningKey, capability: &str) -> bool {
    let owner: ryeos_node_runtime::grant_body::PrincipalId = node.owner.parse().unwrap();
    judge_launch(
        &ryeos_app::launch_authority::GrantReader::from_state(&node.state),
        &LaunchInputs {
            acting_principal: fingerprint(laptop),
            capabilities: vec![capability.to_owned()],
            owner: Ok(Owner::Known(owner)),
            request_facts: None,
        },
    )
    .is_ok()
}

async fn enrolled(node: &mut Node, laptop: &lillux::crypto::Ed25519SigningKey) {
    add_to_record_for_bound_tests(node, laptop);
    handle(request(laptop), caller(laptop), node.state.clone())
        .await
        .expect("a key joined to the owner's record enrols");
}

#[tokio::test]
async fn an_enrolled_grant_is_bounded_by_the_grant_that_held_the_role_when_it_was_written() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(81);
    enrolled(&mut node, &laptop).await;
    let grant = grant_of(&node, &laptop).expect("the grant was written");
    assert_eq!(
        grant.issued.kind,
        ryeos_node_runtime::grant_body::IssueKind::Enrolled
    );
    assert!(grant.issued.was_enrolled_under(node.operator.fingerprint()));
    assert!(admitted(&node, &laptop, SCOPE));
}

#[tokio::test]
async fn a_role_widened_beyond_what_the_owner_holds_gives_the_device_only_what_both_hold() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(82);
    enrolled(&mut node, &laptop).await;
    owner_holds(&node, &[SCOPE, OTHER]);
    plant_role(
        &node.state,
        LISTED_ROLE,
        &[SCOPE, OTHER, WIDER],
        &listed_role_terms(),
    );

    let grant = grant_of(&node, &laptop).unwrap();
    let held: Vec<String> = grant_live_holdings(&node.state, &grant)
        .unwrap()
        .into_iter()
        .map(|holding| holding.capability)
        .collect();
    // (ii) a capability the owner holds is served; (i) one it lacks is not.
    assert!(held.contains(&OTHER.to_owned()), "{held:?}");
    assert!(held.contains(&SCOPE.to_owned()), "{held:?}");
    assert!(!held.contains(&WIDER.to_owned()), "{held:?}");
    assert!(admitted(&node, &laptop, OTHER));
    assert!(!admitted(&node, &laptop, WIDER));
}

#[tokio::test]
async fn a_capability_the_owner_loses_stops_at_the_next_request_and_returns_with_it() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(83);
    plant_role(
        &node.state,
        LISTED_ROLE,
        &[SCOPE, OTHER],
        &listed_role_terms(),
    );
    enrolled(&mut node, &laptop).await;
    owner_holds(&node, &[SCOPE, OTHER]);
    assert!(admitted(&node, &laptop, OTHER));

    // (iii) the owner's grant loses OTHER.
    owner_holds(&node, &[SCOPE]);
    assert!(admitted(&node, &laptop, SCOPE));
    assert!(!admitted(&node, &laptop, OTHER));

    owner_holds(&node, &[SCOPE, OTHER]);
    assert!(admitted(&node, &laptop, OTHER));
}

#[tokio::test]
async fn an_owner_whose_only_covering_grant_is_enrolled_enrols_no_one_and_bounds_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(84);
    enrolled(&mut node, &laptop).await;
    // The operator's own grant no longer covers the role; only the enrolled
    // grant (held by the same identity) does.
    owner_holds(&node, &[OTHER]);
    let owner: ryeos_node_runtime::grant_body::PrincipalId = node.owner.parse().unwrap();
    assert_eq!(
        enrolment_bound_by(&node.state, &owner, &[SCOPE.to_owned()], None).unwrap(),
        None,
        "(iv) an enrolled grant bounds no enrolment"
    );
    assert!(!admitted(&node, &laptop, SCOPE));

    let second = key(85);
    add_to_record_for_bound_tests(&mut node, &second);
    let refused = handle(request(&second), caller(&second), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(refused), NOT_ELIGIBLE);
    assert!(grant_of(&node, &second).is_none());
}

/// The enrolled grant of `laptop` rewritten as the node wrote a
/// self-enrolment before enrolled grants were bounded by their owner: an
/// admission with the enrolment's evidence.
fn make_old(node: &Node, laptop: &lillux::crypto::Ed25519SigningKey) {
    rewrite_issued(node, laptop, true);
}

/// The same rewrite, keeping the `issued.key` an admission may not state when
/// `drop_key` is false: a grant refused for another reason.
fn rewrite_issued(node: &Node, laptop: &lillux::crypto::Ed25519SigningKey, drop_key: bool) {
    let path = node
        .state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", fingerprint(laptop)));
    let raw = std::fs::read_to_string(&path).unwrap();
    let (body, _) =
        lillux::signature::strip_canonical_signature_with_envelope(&raw, "#", None, false).unwrap();
    let old: String = body
        .lines()
        .filter(|line| !(drop_key && line.starts_with("key = ")))
        .map(|line| line.replace("kind = \"enrolled\"", "kind = \"admission\""))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(old.contains("kind = \"admission\""), "{old}");
    std::fs::write(
        &path,
        lillux::signature::sign_content(&old, node.state.identity.signing_key(), "#", None),
    )
    .unwrap();
}

#[tokio::test]
async fn an_old_self_enrolment_is_refused_at_load_and_enrolling_again_replaces_it() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(86);
    enrolled(&mut node, &laptop).await;
    make_old(&node, &laptop);

    // Refused at load with its own code: the key holds nothing.
    let error = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &fingerprint(&laptop),
        &node.state.config.authorized_keys_dir,
        &node.state.identity,
    )
    .unwrap_err();
    let typed = error
        .downcast_ref::<ryeos_node_runtime::identity::AuthorizedKeyError>()
        .expect("a typed refusal");
    assert_eq!(typed.code(), "enrolment_predates_owner_bound");
    assert!(!admitted(&node, &laptop, SCOPE));

    // Enrolling again takes its place and writes an enrolled grant.
    handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .expect("a key whose old enrolment is refused enrols again");
    let grant = grant_of(&node, &laptop).expect("the new grant loads");
    assert_eq!(
        grant.issued.kind,
        ryeos_node_runtime::grant_body::IssueKind::Enrolled
    );
    assert!(admitted(&node, &laptop, SCOPE));

    // Any other existing grant still refuses an enrolment with the one code.
    let again = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(again), NOT_ELIGIBLE);
}

#[tokio::test]
async fn a_grant_refused_for_another_reason_still_blocks_an_enrolment_and_is_left_as_it_was() {
    ryeos_engine::skip_without_live_bundles!();
    let mut node = node();
    let laptop = key(87);
    enrolled(&mut node, &laptop).await;
    // An admission that states a key: refused at load as an invalid field, not
    // as an old self-enrolment.
    rewrite_issued(&node, &laptop, false);
    let path = node
        .state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", fingerprint(&laptop)));
    let before = std::fs::read(&path).unwrap();
    let error = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &fingerprint(&laptop),
        &node.state.config.authorized_keys_dir,
        &node.state.identity,
    )
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<ryeos_node_runtime::identity::AuthorizedKeyError>()
            .map(|typed| typed.code()),
        Some("grant_field_invalid")
    );

    let refused = handle(request(&laptop), caller(&laptop), node.state.clone())
        .await
        .unwrap_err();
    assert_eq!(code_of(refused), NOT_ELIGIBLE);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

fn code_of(error: HandlerError) -> String {
    super::tests::code_of(error)
}
