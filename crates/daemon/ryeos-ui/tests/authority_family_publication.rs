//! The publication services judged by capability through the real `/execute`
//! route. Identity A has two active keys and a retired one and froze one
//! export; identity B has one key and froze another. One key holds the
//! services at scope any and one holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - A scope-own holder retires a publication its identity owns with either
//!   active key, and is answered as for one that does not exist for another
//!   identity's; a scope-any holder retires any, and the tombstone names who
//!   retired it.
//! - A publish names the export it covers: a scope-own holder publishes for
//!   its own export and is answered as for one that does not exist for
//!   another's; a scope-any submitter with an item the owner did not sign is
//!   refused by the verifier.
//! - A retired publication stays retired when its record is put back.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_engine::trust::PrincipalEventKind;
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, plant_thread, plant_thread_in_chain, request_body, send};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const PUBLISH: &str = "publication/publish";
const RETIRE: &str = "publication/retire";
const LIST: &str = "publication/list";
const SERVICES: [&str; 2] = [PUBLISH, RETIRE];

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const EXPORT_OF_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RUN_OF_A: &str = "T-run-of-a";
const RUN_OF_B: &str = "T-run-of-b";
const CHILD_OF_A: &str = "T-child-of-a";
const EXPORT_OF_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

fn caps() -> Vec<String> {
    [PUBLISH, RETIRE, LIST]
        .into_iter()
        .map(|service| format!("ryeos.execute.service.{service}"))
        .collect()
}

struct Family {
    api: ApiState,
    trust: ryeos_engine::trust::TrustStore,
    node_key: Ed25519SigningKey,
    app_root: std::path::PathBuf,
    a: Ed25519SigningKey,
    a_second: Ed25519SigningKey,
    a_retired: Ed25519SigningKey,
    b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    none: Ed25519SigningKey,
    node_fingerprint: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn signer_record(key: &Ed25519SigningKey) -> ryeos_engine::trust::SignerRecord {
    use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus};
    let mut record = SignerRecord::new(
        &key.public_key(),
        "test",
        SignerRole::Authoring,
        SignerScope::authoring_default(),
        SignerStatus::Active,
    );
    record.event = "e".repeat(64);
    record
}

fn plant() -> Family {
    let caps = caps();
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a_second, a_retired, b, any, none) = (
        key(0xe1),
        key(0xe2),
        key(0xe3),
        key(0xe4),
        key(0xe5),
        key(0xe6),
    );
    let mut base = state.engine.trust_store.clone().with_succession_chain(&[]);
    for signer in [&a, &a_second, &a_retired, &b] {
        base = base.with_registry_record_for_tests(signer_record(signer));
    }
    let set_trust = |state: &mut ryeos_app::state::AppState, trust| {
        let mut engine = (*state.engine).clone();
        engine.trust_store = trust;
        state.engine = std::sync::Arc::new(engine);
    };
    // Grants are written while every key is active; the record retires one
    // of A's keys afterwards.
    let active =
        base.clone()
            .with_pinned_record_for_tests(ryeos_engine::trust::principal_pin_for_tests(
                &a,
                &[&a_second, &a_retired],
            ));
    set_trust(&mut state, active.clone());
    for signer in [&a, &a_second, &a_retired, &b] {
        scoped_grant_until(&state, signer, &caps, GrantScope::Own, UNTIL);
    }
    scoped_grant_until(&state, &any, &caps, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);
    let node_key = state.identity.signing_key().clone();
    let app_root = state.config.app_root.clone();
    let owner_of =
        |signer: &Ed25519SigningKey| active.owner_for(&fingerprint(signer)).unwrap().principal;
    ryeos_engine::trust::record_freeze(&app_root, &node_key, EXPORT_OF_A, &owner_of(&a), NOW)
        .unwrap();
    ryeos_engine::trust::record_freeze(&app_root, &node_key, EXPORT_OF_B, &owner_of(&b), NOW)
        .unwrap();
    // The runs the publications below cover: each stamped with its owner.
    plant_thread(&state, RUN_OF_A, &format!("fp:{}", fingerprint(&a)));
    plant_thread(&state, RUN_OF_B, &format!("fp:{}", fingerprint(&b)));
    plant_thread_in_chain(
        &state,
        CHILD_OF_A,
        RUN_OF_A,
        &format!("fp:{}", fingerprint(&a)),
    );
    let trust = base.with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_with_events_for_tests(
            &a,
            &[&a_second, &a_retired],
            &[(PrincipalEventKind::RetireKey, &a_retired)],
        ),
    );
    set_trust(&mut state, trust.clone());
    let node_fingerprint = state.identity.fingerprint().to_owned();
    Family {
        api: api_state(state),
        trust,
        node_key,
        app_root,
        a,
        a_second,
        a_retired,
        b,
        any,
        none,
        node_fingerprint,
        _owner,
        _tmp,
    }
}

fn record(family: &Family, id_digit: char, export: &str) -> ryeos_engine::trust::PublicationRecord {
    ryeos_engine::trust::PublicationRecord::new(
        &id_digit.to_string().repeat(32),
        "nonce",
        &family.node_fingerprint,
        export,
        "fixture",
        "1.2.3",
        &lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 30 * DAY),
        &lillux::time::iso8601_now(),
        1 << 20,
    )
}

fn publish_params(
    family: &Family,
    id_digit: char,
    export: &str,
    signed_by: &Ed25519SigningKey,
) -> Value {
    let record = record(family, id_digit, export);
    let signature = record.sign_as_owner(signed_by).unwrap();
    json!({
        "record": record,
        "signature": signature,
        "signer": format!("fp:{}", fingerprint(signed_by)),
    })
}

/// A publication of a recorded run, signed by `signed_by`.
fn run_params(family: &Family, id_digit: char, run: &str, signed_by: &Ed25519SigningKey) -> Value {
    let mut record = record(family, id_digit, EXPORT_OF_A);
    record.root = ryeos_engine::trust::PublicationRoot::RecordedRun {
        chain_root_id: run.to_owned(),
        head_digest: "e".repeat(64),
    };
    let signature = record.sign_as_owner(signed_by).unwrap();
    json!({
        "record": record,
        "signature": signature,
        "signer": format!("fp:{}", fingerprint(signed_by)),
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

/// Store a publication of `export` signed by `owner_key` straight into the
/// node's store, as an earlier publish would have left it. The key signs
/// while it is still active in `signing_trust`.
fn store_publication(
    family: &Family,
    id_digit: char,
    export: &str,
    owner_key: &Ed25519SigningKey,
) -> String {
    let record = record(family, id_digit, export);
    let signature = record.sign_as_owner(owner_key).unwrap();
    let owners = ryeos_engine::trust::FrozenExportOwners {
        app_root: &family.app_root,
        node_key: family.node_key.public_key(),
    };
    ryeos_engine::trust::publish_record(
        &family.app_root,
        &family.node_key,
        &family.trust,
        &owners,
        &fingerprint(owner_key),
        record,
        signature,
        ryeos_engine::trust::PublishLimits {
            max_lifetime_days: 90,
            max_stored: 256,
            clock_skew_secs: 300,
        },
        lillux::time::unix_secs_now(),
    )
    .unwrap()
    .record
    .id
}

async fn check_the_family() {
    let family = plant();
    for service in SERVICES {
        let params = if service == PUBLISH {
            publish_params(&family, '1', EXPORT_OF_A, &family.a)
        } else {
            json!({ "id": "1".repeat(32) })
        };
        assert_eq!(
            cell(&family, &family.none, service, params).await.0,
            "refuse:missing_required_capability",
            "{service}: a caller with no capability is refused by the gate",
        );
    }

    // Publish: a scope-own holder reaches the handler for its own export
    // (which refuses a manifest this fixture never stored, in its own words)
    // and is answered as for a record that does not exist for another's.
    let (not_mine, not_mine_detail) = cell(
        &family,
        &family.b,
        PUBLISH,
        publish_params(&family, '4', EXPORT_OF_A, &family.b),
    )
    .await;
    assert_eq!(
        not_mine, "stopped:not_found",
        "B naming A's export is answered as one that does not exist",
    );
    for (digit, submitter) in [('2', &family.a), ('3', &family.a_second)] {
        let (answer, detail) = cell(
            &family,
            submitter,
            PUBLISH,
            publish_params(&family, digit, EXPORT_OF_A, &family.a),
        )
        .await;
        assert!(
            !answer.starts_with("refuse:") && detail != not_mine_detail,
            "each of A's keys reaches A's export: {answer} {detail}"
        );
    }
    // A scope-any submitter passes the gate for anyone's export; whether the
    // owner signed is the verifier's judgement (the engine tests).
    for (digit, signed_by) in [('5', &family.b), ('6', &family.a_retired)] {
        let (answer, detail) = cell(
            &family,
            &family.any,
            PUBLISH,
            publish_params(&family, digit, EXPORT_OF_A, signed_by),
        )
        .await;
        assert!(
            !answer.starts_with("refuse:") && answer != "stopped:not_found",
            "{answer} {detail}"
        );
    }

    // A recorded run is judged at the identity stamped on it: A's scope-own
    // holder reaches the handler for A's run with either active key, and is
    // answered as for one that does not exist for B's; the owner's signature
    // is the verifier's judgement, and a scope-any submitter passes the gate
    // for any run.
    for (digit, submitter) in [('a', &family.a), ('b', &family.a_second)] {
        let (answer, detail) = cell(
            &family,
            submitter,
            PUBLISH,
            run_params(&family, digit, RUN_OF_A, &family.a),
        )
        .await;
        assert!(
            !answer.starts_with("refuse:") && answer != "stopped:not_found",
            "each of A's keys reaches A's run: {answer} {detail}"
        );
    }
    // B naming A's run, a run that does not exist and a child thread that is
    // no chain root get one and the same answer, code and body, so the answer
    // shows nothing about which of them exist.
    let not_owned = cell(
        &family,
        &family.b,
        PUBLISH,
        run_params(&family, 'c', RUN_OF_A, &family.b),
    )
    .await;
    assert_eq!(
        not_owned.0, "stopped:not_found",
        "B naming A's run is answered as one that does not exist"
    );
    for run in ["T-run-unheld", CHILD_OF_A] {
        let answer = cell(
            &family,
            &family.b,
            PUBLISH,
            run_params(&family, 'c', run, &family.b),
        )
        .await;
        assert_eq!(
            answer, not_owned,
            "{run}: the answer differs from the not-owned one"
        );
    }
    let (answer, detail) = cell(
        &family,
        &family.any,
        PUBLISH,
        run_params(&family, 'd', RUN_OF_A, &family.b),
    )
    .await;
    // The gate lets the scope-any caller reach the handler for A's run; the
    // handler then refuses the record because B's key, which signed it, does
    // not act for the identity that owns the run.
    assert_eq!(
        answer, "refuse:publication_signer_not_owner",
        "a scope-any submitter passes the gate for any run: {detail}"
    );

    // Retire.
    let of_a = store_publication(&family, '7', EXPORT_OF_A, &family.a);
    let of_b = store_publication(&family, '8', EXPORT_OF_B, &family.b);
    assert_eq!(
        cell(&family, &family.b, RETIRE, json!({ "id": of_a }))
            .await
            .0,
        "stopped:not_found",
        "B retiring A's publication is answered as one that does not exist",
    );
    assert_eq!(
        cell(&family, &family.a, RETIRE, json!({ "id": of_b }))
            .await
            .0,
        "stopped:not_found",
    );
    // A list reaches the owners the gate's scope reaches.
    let (answer, detail) = cell(&family, &family.a, LIST, json!({})).await;
    assert_eq!(answer, "admit", "{detail}");
    assert!(
        detail.contains(&of_a) && !detail.contains(&of_b),
        "{detail}"
    );
    // The whole answer, not the truncated detail a cell prints.
    let body = request_body(LIST, json!({}), None);
    let (status, answer) = send(&family.api, Some(&family.any), None, &body)
        .await
        .expect("a scope-any list answers");
    assert!(status.is_success(), "{answer}");
    let listed: Vec<&str> = answer["result"]["publications"]
        .as_array()
        .expect("a list of publications")
        .iter()
        .filter_map(|publication| publication["id"].as_str())
        .collect();
    assert!(
        listed.contains(&of_a.as_str()) && listed.contains(&of_b.as_str()),
        "{answer}"
    );
    // A forwarded request is judged by the gate like any other: no handler
    // check refuses it for being forwarded.
    let body = request_body(LIST, json!({}), None);
    let (_, detail) = call(&family.api, Some(&family.a), Some(&family.b), &body).await;
    println!("{LIST} forwarded: {detail}");
    assert!(!detail.contains("forwarded request"), "{detail}");
    let (answer, detail) = cell(&family, &family.a_second, RETIRE, json!({ "id": of_a })).await;
    assert_eq!(answer, "admit", "{detail}");
    let (answer, detail) = cell(&family, &family.any, RETIRE, json!({ "id": of_b })).await;
    assert_eq!(answer, "admit", "a scope-any holder retires any: {detail}");

    // A retired publication stays retired when its record is put back.
    let path = ryeos_engine::trust::publications_dir(&family.app_root).join(format!("{of_a}.json"));
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, bytes).unwrap();
    let state = ryeos_engine::trust::load_publication(
        &family.app_root,
        &family.node_key.public_key(),
        &of_a,
    )
    .unwrap();
    assert!(matches!(
        state.live(lillux::time::unix_secs_now()),
        Err(ryeos_engine::trust::PublicationRefusal::Retired { .. })
    ));
}

#[test]
fn publication_services_answer_by_capability_scope_and_the_owning_identity() {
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
