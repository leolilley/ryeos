//! Which UI keeps node authority is node policy, judged at every open.
//!
//! The node's `ui_program_authority` policy lists the publishers whose views
//! and Surfaces keep node authority. These tests run the real mint path over
//! this repository's signed bundles: the shipped ryeos-ui Surface opens at the
//! node tier under the shipped policy, and once a new policy no longer lists
//! its publisher, the next open of the same Surface compiles at the program
//! tier: it acts only through its own bundle's services, and each such act is
//! judged against the visitor's consent at dispatch.

use serde_json::Value;

use ryeos_app::state::AppState;
use ryeos_ui::compiled_binding::{
    CompiledUiBinding, REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE,
    REFUSAL_PROGRAM_SOURCE_OUTSIDE_CEILING,
};
use ryeos_ui::state::get_ui_state;
use ryeos_ui::test_support::{
    build_test_state_with_live_bundles, live_presentation_with_surface, set_program_authority,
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
    let program_tier = binding_for(&state, &after, PROJECT_SURFACE);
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
        attenuation(&program_tier, "surface_route")
            .is_some_and(|reason| reason.starts_with(REFUSAL_PROGRAM_ACT_OUTSIDE_OWN_BUNDLE)),
        "{:?}",
        program_tier.attenuated
    );
    let cancel = format!("affordance:{HISTORY_VIEW}:cancel");
    assert!(
        attenuation(&program_tier, &cancel)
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
