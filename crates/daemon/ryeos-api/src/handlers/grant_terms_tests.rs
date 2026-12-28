//! The live pass-on rule and the stopped node's answer the same for the same
//! stored grants and bundles: what a signer may pass on, and the conditions
//! the grant it writes carries.

use base64::Engine as _;
use ryeos_node_runtime::condition::Condition;
use ryeos_node_runtime::grant_body::GrantCapability;
use ryeos_node_runtime::identity::{
    GrantContent, GrantTerms, Issuance, WildcardPolicy, write_authorized_key_toml,
};
use ryeos_node_runtime::offline_admission::{OfflineRefusal, offline_pass_on_conditions};

use super::require_caller_holds;
use crate::handler_error::HandlerError;

const ROLE_HELD: &str = "ryeos.execute.service.objects/get";
const CONDITIONED: &str = "ryeos.execute.service.objects/conditioned";
const KEPT: &str = "ryeos.execute.service.objects/kept";
const UNHELD: &str = "ryeos.execute.service.objects/unheld";
const STOP: &str = ryeos_node_runtime::identity::OFFLINE_STOP_SCOPE;

/// What each rule answers: the carried conditions, or the refusal's code.
#[derive(Debug, PartialEq)]
enum Answer {
    Passes(Vec<Condition>),
    Refused(String),
}

fn live(state: &ryeos_app::state::AppState, names: &[&str]) -> Answer {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let context = ryeos_app::handler_context::HandlerContext::new_with_authority(
        operator.principal_id(),
        vec![],
        true,
        Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    match require_caller_holds(state, &context, &names, None) {
        Ok(conditions) => Answer::Passes(conditions),
        Err(HandlerError::Structured { code, .. }) => Answer::Refused(code),
        Err(other) => panic!("unexpected refusal {other:?}"),
    }
}

fn offline(state: &ryeos_app::state::AppState, names: &[&str]) -> Answer {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    match offline_pass_on_conditions(
        &state.config.app_root,
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        operator.fingerprint(),
        &names,
    ) {
        Ok(conditions) => Answer::Passes(conditions),
        Err(OfflineRefusal::Refused { code, detail }) => {
            eprintln!("offline refusal for {names:?}: {code}: {detail}");
            Answer::Refused(code.to_owned())
        }
        Err(other) => panic!("unexpected offline refusal {other:?}"),
    }
}

/// The operator's own grant: the `full` role when `with_role`, and the
/// conditioned and kept direct entries.
fn write_operator_grant(state: &ryeos_app::state::AppState, with_role: bool) {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .expect("the operator's identity")
        .principal;
    let mut content = GrantContent::direct_any(identity.clone(), "operator", &[]);
    if with_role {
        content.roles.push("full".to_owned());
    }
    content
        .capabilities
        .push(GrantCapability::any(CONDITIONED).when(Condition::LocalSocket {}));
    content.capabilities.push(GrantCapability::any(KEPT).kept());
    if !with_role {
        // The stop name as a plain direct entry, which may be passed on.
        content.capabilities.push(GrantCapability::any(STOP));
    }
    write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued: Issuance::admission(identity, "genesis"),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

/// The stopped node reads its roles from the bundles it has registered, so
/// the fixture registers the bundle its engine was built over.
fn register_core_bundle(state: &ryeos_app::state::AppState) {
    let core = ryeos_engine::test_support::core_bundle_root();
    let directory = state.config.app_root.join(".ryeos/node/bundles");
    std::fs::create_dir_all(&directory).unwrap();
    // The stopped node finds its key where a node initialised by `ryeos init`
    // keeps it.
    let key = state
        .config
        .app_root
        .join(".ryeos/node/identity/private_key.pem");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::copy(&state.config.node_signing_key_path, &key).unwrap();
    // The registry the stopped node loads trusts the keys the shipped bundle
    // is signed by, as an initialised node's does.
    let node_key = lillux::crypto::load_signing_key(&key).unwrap();
    for publisher in [
        ryeos_engine::test_support::platform_author_verifying_key(),
        ryeos_engine::test_support::dev_publisher_verifying_key(),
    ] {
        ryeos_engine::test_support::pin_signer_chained(
            &state.config.app_root,
            &node_key,
            &publisher,
            "fixture publisher",
            ryeos_engine::trust::SignerRole::Publisher,
            ryeos_engine::trust::SignerScope::everywhere(),
            None,
        );
    }
    // A registration is the node's signed record naming the bundle's path.
    let body = serde_yaml::to_string(&serde_json::json!({
        "kind": "node",
        "path": core.to_str().unwrap(),
    }))
    .unwrap();
    std::fs::write(
        directory.join("core.yaml"),
        lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    )
    .unwrap();
}

#[test]
fn live_and_offline_answer_the_same_for_the_same_grants_and_bundles() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
    register_core_bundle(&state);

    // Held through the full role, and directly with a condition of its own.
    write_operator_grant(&state, true);
    for names in [&[ROLE_HELD][..], &[CONDITIONED], &[ROLE_HELD, CONDITIONED]] {
        let (live, offline) = (live(&state, names), offline(&state, names));
        assert!(matches!(live, Answer::Passes(_)), "{names:?}: {live:?}");
        assert_eq!(live, offline, "{names:?}");
    }
    let Answer::Passes(carried) = live(&state, &[CONDITIONED]) else {
        unreachable!()
    };
    assert!(carried.contains(&Condition::LocalSocket {}), "{carried:?}");
    // The full role's stop entry carries no leave to pass it on, and its
    // wildcard never carries the stop: both rules refuse it alike.
    assert_eq!(
        live(&state, &[STOP]),
        Answer::Refused("issuer_not_holding".to_owned())
    );
    assert_eq!(live(&state, &[STOP]), offline(&state, &[STOP]));

    // Held only directly: a kept entry and an unheld name are refused alike.
    write_operator_grant(&state, false);
    for names in [
        &[CONDITIONED][..],
        &[KEPT],
        &[UNHELD],
        &[CONDITIONED, UNHELD],
    ] {
        assert_eq!(live(&state, names), offline(&state, names), "{names:?}");
    }
    // The stop in an entry that may be passed on, passes on alike.
    let stop = live(&state, &[STOP]);
    assert!(matches!(stop, Answer::Passes(_)), "{stop:?}");
    assert_eq!(stop, offline(&state, &[STOP]));
    assert_eq!(
        live(&state, &[KEPT]),
        Answer::Refused("issuer_not_holding".to_owned())
    );
    assert_eq!(
        live(&state, &[UNHELD]),
        Answer::Refused("issuer_not_holding".to_owned())
    );
}
