//! The product services judged at the owner of the product witness they name,
//! through the real `/execute` route. A witness this node does not hold has no
//! owner, so only a scope-any holder reaches the handler for it, except where
//! the service creates the record (receive), which any holder of the
//! capability reaches for its own.
//!
//! - product-accept and product-offer name an upload stage: a stage another
//!   identity's key holds answers a scope-own holder as absent, a scope-any
//!   holder reaches the handler; an offer that names no stage creates one.
//! - A caller with no capability is refused by the service gate.
//! - import, push and compose name a witness the node does not hold: a
//!   scope-own holder is answered as for one that does not exist, a scope-any
//!   holder reaches the handler.
//! - receive names a witness the node does not hold yet: both reach the
//!   handler, because the received product is the caller's own.
//! - compose names every selected witness: one absent witness refuses a
//!   scope-own caller for the whole call, and a list element that names no
//!   witness is refused whatever the scope.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const IMPORT: &str = "external-content/import-retained-product";
const RECEIVE: &str = "external-content/receive-product";
const PUSH: &str = "external-content/push-product";
const COMPOSE: &str = "external-content/compose-product";
const ACCEPT: &str = "external-content/product-accept";
const OFFER: &str = "external-content/product-offer";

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
    /// A stage another identity's key holds.
    stage: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant() -> Family {
    let caps: Vec<String> = [IMPORT, RECEIVE, PUSH, COMPOSE, ACCEPT, OFFER]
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
    let stage = {
        let authority = state.state_store.pinned_state_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let publication =
            ryeos_state::DurableCasPublicationKey::external_content_import(&hash('a')).unwrap();
        authority
            .require_recovery()
            .unwrap()
            .begin_durable_cas_upload_admitted(
                &guard,
                &fingerprint(&other),
                "test-import",
                &publication,
                None,
            )
            .unwrap()
            .staging_id()
            .to_owned()
    };
    scoped_grant_until(&state, &own, &caps, GrantScope::Own, UNTIL);
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);
    Family {
        api: api_state(state),
        own,
        any,
        none,
        stage,
        _owner,
        _tmp,
    }
}

fn hash(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn import_params() -> Value {
    json!({
        "witness_hash": hash('a'),
        "witness_source": {"kind": "local_capture"},
        "maximum_bytes": 1,
    })
}

fn receive_params() -> Value {
    json!({
        "remote": "origin",
        "witness_hash": hash('a'),
        "origin_admission_hash": hash('b'),
        "maximum_bytes": 1,
    })
}

fn push_params() -> Value {
    json!({
        "remote": "origin",
        "witness_hash": hash('a'),
        "origin_admission_hash": hash('b'),
    })
}

fn selection(witness: Option<&str>) -> Value {
    let mut value = json!({
        "declaration_id": "runtime",
        "witness_source": {"kind": "local_capture"},
    });
    if let Some(witness) = witness {
        value["witness_hash"] = json!(witness);
    }
    value
}

fn compose_params(selections: Vec<Value>) -> Value {
    json!({
        "consumer_ref": "config:test/environment",
        "project_context": null,
        "selections": selections,
        "maximum_bytes": 1,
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
/// Whether a call got past the gate. A push-form offer from a local key is
/// then refused by the handler itself, which asks for an authenticated origin
/// site: that refusal is the handler's, not the gate's.
fn reached(cell: &str) -> bool {
    cell == "refuse:origin_site_required"
        || (!cell.starts_with("refuse:") && cell != "stopped:not_found")
}

async fn check_the_family() {
    let family = plant();
    let cases = [
        (IMPORT, import_params(), false),
        (PUSH, push_params(), false),
        (
            COMPOSE,
            compose_params(vec![
                selection(Some(&hash('a'))),
                selection(Some(&hash('c'))),
            ]),
            false,
        ),
        (RECEIVE, receive_params(), true),
    ];
    for (service, params, creates) in cases {
        assert_eq!(
            cell(&family, &family.none, service, params.clone()).await.0,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
        let own = cell(&family, &family.own, service, params.clone()).await.0;
        if creates {
            assert!(
                reached(&own),
                "{service}: the received product is the caller's own: {own}"
            );
        } else {
            assert_eq!(
                own, "stopped:not_found",
                "{service}: a witness the node does not hold answers a scope-own holder as absent"
            );
        }
        let any = cell(&family, &family.any, service, params).await.0;
        assert!(
            reached(&any),
            "{service}: a scope-any holder reaches the handler: {any}"
        );
    }

    // A stage another identity's key holds is judged at that identity.
    let accept = json!({
        "staging_id": family.stage,
        "witness_hash": hash('a'),
        "origin_admission_hash": hash('b'),
        "maximum_bytes": 1,
    });
    let offer = |staging_id: Option<&str>| {
        let mut params = json!({
            "witness_hash": hash('a'),
            "origin_admission_hash": hash('b'),
            "maximum_bytes": 1,
            "origin_admission": {},
            "objects": [],
        });
        if let Some(staging_id) = staging_id {
            params["staging_id"] = json!(staging_id);
        }
        params
    };
    for (service, params) in [(ACCEPT, accept), (OFFER, offer(Some(&family.stage)))] {
        // An accept finds no stage of the holder's own; an offer from a local
        // key is refused by its handler before any stage is looked up.
        let expected = if service == OFFER {
            "refuse:origin_site_required"
        } else {
            "stopped:not_found"
        };
        assert_eq!(
            cell(&family, &family.own, service, params.clone()).await.0,
            expected,
            "{service}: another identity's stage answers a scope-own holder as absent",
        );
        let any = cell(&family, &family.any, service, params).await.0;
        assert!(
            reached(&any),
            "{service}: a scope-any holder reaches the stage: {any}"
        );
    }
    let new_stage = cell(&family, &family.own, OFFER, offer(None)).await.0;
    assert!(
        reached(&new_stage),
        "an offer that names no stage creates one: {new_stage}"
    );

    // A list element that names no witness is refused by the gate, whatever
    // the scope, so the gate never judges fewer witnesses than the call names.
    let unnamed = compose_params(vec![selection(Some(&hash('a'))), selection(None)]);
    for signer in [&family.own, &family.any] {
        let (answer, detail) = cell(&family, signer, COMPOSE, unnamed.clone()).await;
        assert_ne!(answer, "admit", "{detail}");
        assert!(detail.contains("request_field_missing"), "{detail}");
    }
}

#[test]
fn product_witness_services_answer_by_capability_scope_and_the_witness_owner() {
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
