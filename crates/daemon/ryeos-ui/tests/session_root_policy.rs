//! A member's presentation root is held to the Surfaces its class admits: the
//! root's own ceiling must sit inside the union of its class's Surfaces'
//! ceilings, at mint and on every dispatch to the root.

use std::sync::Arc;

use ryeos_ui::session_root_policy::{CeilingLane, require_root_target_covered};
use ryeos_ui::session_surface_policy::SURFACE_NOT_IN_SESSION_POLICY;
use ryeos_ui::test_support as test_state;

const MEMBER_HOME: &str = "surface:ryeos/ui/member-home";

fn presentation(sources: &[&str]) -> String {
    let sources: String = sources
        .iter()
        .map(|source| format!("      - {source}\n"))
        .collect();
    format!(
        "category: test\nversion: '1'\nshared_presentation:\n  schema: 2\n  title: Test presentation\n  launcher: launch\n  dialogs:\n    - id: launch\n      title: Launch\n      view: 'view:ryeos/ui/launcher'\n  capabilities:\n    sources:\n{sources}    affordances: []\n"
    )
}

fn guest_state() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    ryeos_app::state::AppState,
    String,
) {
    let (tmp, store, mut state) = test_state::build_test_state_with_live_bundles();
    ryeos_api::test_support::set_membership_classes_with_surfaces(
        &mut state,
        &[("guest", &["ryeos.fetch.item.*"], &[MEMBER_HOME])],
    );
    let member = ryeos_api::test_support::admit_key_into_class(
        &state,
        &lillux::crypto::Ed25519SigningKey::from_seed(&[0x61; 32]),
        "guest",
        &[],
    );
    (tmp, store, state, member)
}

async fn mint(
    state: &ryeos_app::state::AppState,
    ctx: ryeos_app::handler_context::HandlerContext,
    principal: String,
    config_name: &str,
) -> anyhow::Result<serde_json::Value> {
    ryeos_ui::handlers::ui_launch_mint::handle(
        ryeos_ui::handlers::ui_launch_mint::Request {
            ui_binding_contract_revision: ryeos_ui::UI_BINDING_CONTRACT_REVISION.into(),
            root_ref: format!("config:{config_name}"),
            project_path: None,
            user_principal_id: Some(principal),
            scopes: None,
        },
        ctx,
        Arc::new(state.clone()),
    )
    .await
}

#[tokio::test]
async fn a_member_mint_is_refused_for_a_root_wider_than_its_class_and_the_operator_is_not() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state, member) = guest_state();
    test_state::write_fixture_bundle_item(
        &state,
        "config/test/root-wide.yaml",
        &presentation(&[
            "ryeos.execute.service.ui/ryeos-ui/config/get",
            "ryeos.execute.service.node/status",
        ]),
    );
    test_state::write_fixture_bundle_item(
        &state,
        "config/test/root-narrow.yaml",
        &presentation(&["ryeos.execute.service.ui/ryeos-ui/config/get"]),
    );
    let member_ctx = |principal: &str| {
        ryeos_app::handler_context::HandlerContext::new(
            principal.to_owned(),
            vec!["*".into()],
            true,
        )
    };

    let error = mint(
        &state,
        member_ctx(&member),
        member.clone(),
        "test/root-wide",
    )
    .await
    .expect_err("the root reaches node/status, which member-home does not");
    let message = format!("{error:#}");
    assert!(message.contains(SURFACE_NOT_IN_SESSION_POLICY), "{message}");
    assert!(message.contains("node/status"), "{message}");
    assert!(message.contains("guest"), "{message}");

    mint(
        &state,
        member_ctx(&member),
        member.clone(),
        "test/root-narrow",
    )
    .await
    .expect("a root inside the class's Surfaces mints");

    let operator = test_state::operator_launch_context(&state);
    let principal = operator.fingerprint.clone();
    mint(&state, operator, principal, "test/root-wide")
        .await
        .expect("the operator's mint is unaffected");
}

#[test]
fn a_dispatch_on_the_root_is_held_to_the_class_lane_by_lane() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state, member) = guest_state();
    let ctx =
        ryeos_app::handler_context::HandlerContext::new(member.clone(), vec!["*".into()], true);
    let check = |lane, target: &str| {
        require_root_target_covered(&state, &ctx, &member, "config:test/root", lane, target)
    };
    check(CeilingLane::Sources, "service:ui/ryeos-ui/config/get")
        .expect("member-home reads config/get");

    let error = check(CeilingLane::Sources, "service:node/status").expect_err("not in member-home");
    let message = format!("{error:#}");
    assert!(message.contains(SURFACE_NOT_IN_SESSION_POLICY), "{message}");
    assert!(message.contains("node/status"), "{message}");

    // member-home has no affordances: even a service it reads is not an act.
    check(CeilingLane::Affordances, "service:ui/ryeos-ui/config/get")
        .expect_err("the affordances lane is empty");

    let operator = test_state::operator_launch_context(&state);
    require_root_target_covered(
        &state,
        &operator,
        &operator.fingerprint,
        "config:test/root",
        CeilingLane::Affordances,
        "service:node/status",
    )
    .expect("the operator is not judged");
}

#[test]
fn a_key_of_the_operators_owner_is_held_to_its_class_and_an_operator_signer_is_not() {
    let (_tmp, _store, mut state, _member) = guest_state();
    let added = lillux::crypto::Ed25519SigningKey::from_seed(&[0x62; 32]);
    let device = ryeos_api::test_support::add_key_to_operator_record(&mut state, &added);
    let admitted = ryeos_api::test_support::admit_key_into_class(&state, &added, "guest", &[]);
    assert_eq!(admitted, device);
    let signer = lillux::crypto::Ed25519SigningKey::from_seed(&[0x63; 32]);
    let signer_key = ryeos_api::test_support::add_operator_role_signer(
        &mut state,
        &signer,
        ryeos_engine::trust::SignerStatus::Active,
    );

    // A key that speaks for the operator's owner is not the operator: the
    // root is held to its own class's Surfaces, lane by lane.
    let device_ctx =
        ryeos_app::handler_context::HandlerContext::new(device.clone(), vec!["*".into()], true);
    require_root_target_covered(
        &state,
        &device_ctx,
        &device,
        "config:test/root",
        CeilingLane::Sources,
        "service:ui/ryeos-ui/config/get",
    )
    .expect("its class reads config/get");
    let error = require_root_target_covered(
        &state,
        &device_ctx,
        &device,
        "config:test/root",
        CeilingLane::Sources,
        "service:node/status",
    )
    .expect_err("its class does not reach node/status");
    let message = format!("{error:#}");
    assert!(message.contains(SURFACE_NOT_IN_SESSION_POLICY), "{message}");
    assert!(message.contains("guest"), "{message}");

    // An active operator signer is the operator and is not judged.
    let signer_ctx =
        ryeos_app::handler_context::HandlerContext::new(signer_key.clone(), vec!["*".into()], true);
    require_root_target_covered(
        &state,
        &signer_ctx,
        &signer_key,
        "config:test/root",
        CeilingLane::Affordances,
        "service:node/status",
    )
    .expect("an active operator signer is not judged");
}
