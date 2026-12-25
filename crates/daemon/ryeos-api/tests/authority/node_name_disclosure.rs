//! Who sees the node's name. The two shipped service items that answer with it
//! declare it per tier, and the answer is shaped by the caller's tier: a
//! caller whose tier does not list `/node_name` does not receive it, whatever
//! else its tier lists.

use ryeos_node_runtime::disclosure::{DisclosureClass, ServiceDisclosure, shape_result};
use serde_json::{Value, json};

const PUBLIC_KEY_ITEM: &str =
    include_str!("../../../../../bundles/core/.ryeos/services/identity/public_key.yaml");
const STATUS_ITEM: &str =
    include_str!("../../../../../bundles/core/.ryeos/services/node/status.yaml");

fn declared(item: &str) -> ServiceDisclosure {
    let item: Value = serde_yaml::from_str(item).unwrap();
    ServiceDisclosure::parse(&item["disclosure"]).unwrap()
}

fn answer_for(item: &str, class: DisclosureClass, result: Value) -> Value {
    let declared = declared(item);
    shape_result(class, Some(&declared), result, declared.bounds()).unwrap_or(Value::Null)
}

fn name_of(answer: &Value) -> Option<&str> {
    answer.get("node_name").and_then(Value::as_str)
}

fn public_key_answer() -> Value {
    json!({
        "principal_id": "fp:aa",
        "fingerprint": "aa",
        "signing_key": "ed25519:AAAA",
        "site_id": "site",
        "node_name": "kitchen",
        "version": "1",
        "vault_fingerprint": "bb",
    })
}

fn status_answer() -> Value {
    json!({
        "node_id": "fp:aa",
        "node_name": "kitchen",
        "version": "1",
        "revision": "r",
        "build_date": "d",
        "started_at": "t",
        "uptime_seconds": 1,
        "bind": "127.0.0.1:1",
        "active_threads": 0,
    })
}

#[test]
fn the_public_key_answer_shows_the_name_to_the_tiers_that_list_it_and_to_no_other() {
    for class in [
        DisclosureClass::Operator,
        DisclosureClass::Principal,
        DisclosureClass::Public,
    ] {
        let answer = answer_for(PUBLIC_KEY_ITEM, class, public_key_answer());
        assert_eq!(name_of(&answer), Some("kitchen"), "{class:?}: {answer}");
    }
    // A nameless node answers null to every tier, and the field is not made up.
    let mut nameless = public_key_answer();
    nameless["node_name"] = Value::Null;
    let answer = answer_for(PUBLIC_KEY_ITEM, DisclosureClass::Public, nameless);
    assert_eq!(answer["node_name"], Value::Null, "{answer}");
}

#[test]
fn the_status_answer_shows_the_name_to_the_operator_and_principal_and_not_to_the_public() {
    for class in [DisclosureClass::Operator, DisclosureClass::Principal] {
        let answer = answer_for(STATUS_ITEM, class, status_answer());
        assert_eq!(name_of(&answer), Some("kitchen"), "{class:?}: {answer}");
    }
    let answer = answer_for(STATUS_ITEM, DisclosureClass::Public, status_answer());
    assert_eq!(name_of(&answer), None, "{answer}");
    assert!(
        !answer.to_string().contains("kitchen"),
        "the public tier of the status answer carries no trace of the name: {answer}"
    );
}

#[test]
fn a_name_set_in_a_field_no_tier_lists_is_never_shown() {
    let mut result = status_answer();
    result["former_node_name"] = json!("old-name");
    for class in [DisclosureClass::Principal, DisclosureClass::Public] {
        let answer = answer_for(STATUS_ITEM, class, result.clone());
        assert!(
            !answer.to_string().contains("old-name"),
            "{class:?} must not read a name no tier lists: {answer}"
        );
    }
}
