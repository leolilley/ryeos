//! The qualification services judged at the identity that owns the record
//! they name, through the real `/execute` route.
//!
//! - export and the candidate program name a published qualification by hash:
//!   one this node does not hold has no owner, so a scope-own holder is
//!   answered as for a record that does not exist and a scope-any holder
//!   reaches the handler.
//! - accept names the issuer of the signed testimony: a scope-own holder
//!   reaches the handler for a testimony issued by its own key, is answered
//!   as for a record that does not exist for another identity's, and a
//!   scope-any holder reaches either. The handler then verifies the signature
//!   under that issuer's own key before anything is stored.
//! - the product program names every selected witness, as compose does.
//! - A caller with no capability is refused by the service gate.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_api::test_support::product_witness_fixtures::plant_product_qualification;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const EXPORT: &str = "external-content/export-qualification-testimony";
const ACCEPT: &str = "external-content/accept-qualification-testimony";
const CANDIDATE: &str = "external-execution/admit-candidate-program";
const PROGRAM: &str = "external-execution/admit-product-program";

/// Stack for the test's calls: a debug build's handler futures overflow the
/// default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Family {
    api: ApiState,
    own: Ed25519SigningKey,
    any: Ed25519SigningKey,
    none: Ed25519SigningKey,
    other: Ed25519SigningKey,
    /// The key a published qualification belongs to.
    holder: Ed25519SigningKey,
    /// A node-signed qualification of the holder's product.
    real: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps: Vec<String> = [EXPORT, ACCEPT, CANDIDATE, PROGRAM]
        .into_iter()
        .map(|service| format!("ryeos.execute.service.{service}"))
        .collect();
    let Planted {
        _tmp,
        _owner,
        state,
        ..
    } = planted_node();
    let (own, any, none, other) = (key(0xf1), key(0xf2), key(0xf3), key(0xf4));
    let holder = key(0xf5);
    let real = plant_product_qualification(&state, &format!("fp:{}", fingerprint(&holder)));
    scoped_grant_until(&state, &holder, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &own, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);
    Family {
        api: api_state(state),
        own,
        any,
        none,
        other,
        holder,
        real,
        _owner,
        _tmp,
    }
}

fn hash(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn export_params() -> Value {
    export_params_for(&hash('a'))
}

fn export_params_for(qualification: &str) -> Value {
    json!({
        "remote": "origin",
        "qualification_hash": qualification,
        "acceptance_policy_ref": "config:fixtures/acceptance",
    })
}

fn candidate_params() -> Value {
    candidate_params_for(&hash('a'))
}

fn candidate_params_for(attestation: &str) -> Value {
    json!({
        "activation_ref": "activation",
        "coordinate_id": "coordinate",
        "attestation_hash": attestation,
        "runtime_manifest_hash": hash('b'),
        "required_claims": [],
        "remote_testimony": null,
    })
}

fn program_params(witnesses: &[&str]) -> Value {
    let selections: Vec<Value> = witnesses
        .iter()
        .map(|witness| {
            json!({
                "declaration_id": "runtime",
                "witness_source": {"kind": "local_capture"},
                "witness_hash": witness,
            })
        })
        .collect();
    json!({"consumer_ref": "config:test/environment", "product_selections": selections})
}

/// A testimony body that names `issuer` and is signed by nobody: the gate
/// judges the owner it names, the handler refuses the signature.
fn accept_params(issuer: &Ed25519SigningKey) -> Value {
    json!({
        "testimony": {
            "issuer": format!("fp:{}", fingerprint(issuer)),
            "signature": "unsigned",
        },
    })
}

async fn cell(
    family: &Family,
    signer: &Ed25519SigningKey,
    service: &str,
    params: Value,
) -> (String, String) {
    let body = request_body(service, params, None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    println!("{service} {}: {cell}: {detail}", fingerprint(signer));
    (cell, detail)
}

/// Whether the gate let the call through to its handler: not refused, and
/// not answered as a record that does not exist.
/// Whether a call got past the gate. A testimony from a local key is then
/// refused by the handler itself, which asks for an authenticated origin
/// site: that refusal is the handler's, not the gate's.
fn reached(cell: &str) -> bool {
    cell == "refuse:origin_site_required"
        || (!cell.starts_with("refuse:") && cell != "stopped:not_found")
}

async fn check_the_family() {
    let family = plant();
    for (service, params) in [
        (EXPORT, export_params()),
        (CANDIDATE, candidate_params()),
        (PROGRAM, program_params(&[&hash('a'), &hash('c')])),
    ] {
        assert_eq!(
            cell(&family, &family.none, service, params.clone()).await.0,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
        assert_eq!(
            cell(&family, &family.own, service, params.clone()).await.0,
            "stopped:not_found",
            "{service}: a record the node does not hold answers a scope-own holder as absent",
        );
        let any = cell(&family, &family.any, service, params).await.0;
        assert!(
            reached(&any),
            "{service}: a scope-any holder reaches the handler: {any}"
        );
    }

    // A real qualification is judged at the identity that owns its product.
    // Another identity at scope own gets the whole answer an absent hash
    // gets; scope any and the owner's own key reach the handler.
    for (service, params_for) in [
        (EXPORT, export_params_for as fn(&str) -> Value),
        (CANDIDATE, candidate_params_for),
    ] {
        let absent = cell(&family, &family.own, service, params_for(&hash('e'))).await;
        let hidden = cell(&family, &family.own, service, params_for(&family.real)).await;
        assert_eq!(hidden.0, "stopped:not_found", "{service}: {}", hidden.1);
        assert_eq!(
            hidden, absent,
            "{service}: another identity's qualification answers exactly as an absent one"
        );
        for (name, signer) in [("scope any", &family.any), ("the owner", &family.holder)] {
            let (answer, detail) = cell(&family, signer, service, params_for(&family.real)).await;
            assert!(
                reached(&answer),
                "{service}: {name} reaches the handler for a real qualification: {answer} {detail}"
            );
        }
    }

    // A testimony is judged at the identity that issued it.
    let own = accept_params(&family.own);
    let others = accept_params(&family.other);
    assert_eq!(
        cell(&family, &family.none, ACCEPT, own.clone()).await.0,
        "refuse:missing_required_capability",
    );
    let (answer, detail) = cell(&family, &family.own, ACCEPT, own.clone()).await;
    assert!(
        reached(&answer),
        "a testimony issued by the caller's own key reaches the handler: {answer} {detail}"
    );
    assert_eq!(
        cell(&family, &family.own, ACCEPT, others.clone()).await.0,
        "stopped:not_found",
        "another identity's testimony answers a scope-own holder as absent",
    );
    for params in [own, others] {
        let any = cell(&family, &family.any, ACCEPT, params).await.0;
        assert!(
            reached(&any),
            "a scope-any holder reaches any issuer's testimony: {any}"
        );
    }

    // A list element that names no witness is refused whatever the scope.
    let mut unnamed = program_params(&[&hash('a'), &hash('c')]);
    unnamed["product_selections"][1]
        .as_object_mut()
        .unwrap()
        .remove("witness_hash");
    for signer in [&family.own, &family.any] {
        let (answer, detail) = cell(&family, signer, PROGRAM, unnamed.clone()).await;
        assert_ne!(answer, "admit", "{detail}");
        assert!(detail.contains("request_field_missing"), "{detail}");
    }
}

#[test]
fn qualification_services_answer_by_capability_scope_and_the_owning_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_family())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
