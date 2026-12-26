//! A caller whose scope covers a project reads its file names and bytes: the
//! `tree/list` and `blob/read` items name them in the `principal` tier, so a
//! caller that is not the node's configured operator still receives them, and
//! the answers fit the caps the items declare. The caps and the limits the
//! handlers read are numbers of the same signed items, so a test over the
//! shipped items holds that an owner raising a limit cannot make the
//! disclosure cap cut the answer.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use ryeos_node_runtime::disclosure::{DisclosureClass, ServiceDisclosure, shape_result};
use serde_json::{Value, json};

/// Room the answer's other fields (path, digest, size, encoding) may take.
const ENVELOPE_BYTES: u64 = 8192;

fn item(relative: &str) -> Value {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(relative);
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn tree_item() -> Value {
    item("bundles/core/.ryeos/services/tree/list.yaml")
}

fn blob_item() -> Value {
    item("bundles/core/.ryeos/services/blob/read.yaml")
}

fn tree_diff_item() -> Value {
    item("bundles/core/.ryeos/services/tree/diff.yaml")
}

fn blob_diff_item() -> Value {
    item("bundles/core/.ryeos/services/blob/diff.yaml")
}

fn disclosure(item: &Value) -> ServiceDisclosure {
    ServiceDisclosure::parse(item.get("disclosure").expect("disclosure block")).unwrap()
}

fn limit(item: &Value, name: &str) -> u64 {
    item.pointer(&format!("/limits/{name}"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("the item declares no `{name}` limit"))
}

#[test]
fn a_scoped_caller_receives_the_names_of_a_full_directory() {
    let item = tree_item();
    let disclosure = disclosure(&item);
    let entries: Vec<Value> = (0..limit(&item, "max_items"))
        .map(|n| json!({"name": format!("{n:04}{}", "n".repeat(250)), "kind": "file", "size": 1, "mode": 420}))
        .collect();
    let answer = json!({"path": "src", "entries": entries, "truncated": false});
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer.clone(),
        disclosure.bounds(),
    )
    .expect("a directory at the shipped limit, with long names, fits the caps");
    assert_eq!(shaped, answer);
}

#[test]
fn a_scoped_caller_receives_a_full_tree_diff() {
    let item = tree_diff_item();
    let disclosure = disclosure(&item);
    let long = |n: u64| format!("{n:04}{}", "p".repeat(250));
    let max = limit(&item, "max_items");
    let answer = json!({
        "added": (0..max / 3).map(|n| json!({"path": long(n), "size": 1, "mode": 420})).collect::<Vec<_>>(),
        "removed": (0..max / 3).map(|n| json!({"path": long(n), "size": 1, "mode": 420})).collect::<Vec<_>>(),
        "changed": (0..max - 2 * (max / 3)).map(|n| json!({
            "path": long(n), "from": {"size": 1, "mode": 420}, "to": {"size": 2, "mode": 493},
        })).collect::<Vec<_>>(),
        "truncated": true,
    });
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer.clone(),
        disclosure.bounds(),
    )
    .expect("a diff at the shipped limit, with long paths, fits the caps");
    assert_eq!(shaped, answer);
}

#[test]
fn a_scoped_caller_receives_the_hunks_of_a_diff_at_the_limits() {
    let item = blob_diff_item();
    let disclosure = disclosure(&item);
    let hunks = limit(&item, "max_hunks");
    let answer = json!({
        "path": "src/main.rs",
        "binary": false,
        "from": {"present": true, "size": 10},
        "to": {"present": true, "size": 11},
        "hunks": (0..hunks).map(|n| json!({
            "from_start": n, "from_lines": 7, "to_start": n, "to_lines": 7,
            "lines": (0..7).map(|l| json!({"op": "context", "text": format!("line {l} {}", "t".repeat(200))})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "truncated": false,
    });
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer.clone(),
        disclosure.bounds(),
    )
    .expect("the most hunks the item allows fit its disclosure caps");
    assert_eq!(shaped, answer);
}

#[test]
fn a_scoped_caller_receives_the_bytes_of_a_file_at_the_limit() {
    let item = blob_item();
    let disclosure = disclosure(&item);
    let bytes = vec![b'x'; limit(&item, "max_result_bytes") as usize];
    let answer = json!({
        "path": "src/main.rs",
        "digest": "ab".repeat(32),
        "size": bytes.len(),
        "encoding": "base64",
        "data": base64::engine::general_purpose::STANDARD.encode(&bytes),
    });
    let shaped = shape_result(
        DisclosureClass::Principal,
        Some(&disclosure),
        answer.clone(),
        disclosure.bounds(),
    )
    .expect("a blob at the shipped limit fits the disclosure cap once encoded");
    assert_eq!(shaped, answer);
}

#[test]
fn the_disclosure_caps_hold_every_answer_the_limits_allow() {
    let blob = blob_item();
    let raw = limit(&blob, "max_result_bytes");
    let encoded = raw.div_ceil(3) * 4;
    let cap = blob
        .pointer("/disclosure/max_result_bytes")
        .and_then(Value::as_u64)
        .expect("blob/read declares a disclosure result cap");
    assert!(
        cap >= encoded + ENVELOPE_BYTES,
        "blob/read's disclosure cap {cap} must hold limits.max_result_bytes {raw} base64-encoded \
         ({encoded}) and its envelope"
    );
    // Every answer line is a line of one side's text; JSON escaping can grow a
    // control byte six-fold, and both sides' text can be in the answer.
    let diff = blob_diff_item();
    let both_sides_escaped = 12 * limit(&diff, "max_blob_bytes");
    let diff_cap = diff
        .pointer("/disclosure/max_result_bytes")
        .and_then(Value::as_u64)
        .expect("blob/diff declares a disclosure result cap");
    assert!(
        diff_cap >= both_sides_escaped + ENVELOPE_BYTES,
        "blob/diff's disclosure cap {diff_cap} must hold both sides' text at limits.max_blob_bytes, \
         escaped ({both_sides_escaped}), and its envelope"
    );
    let tree_diff = tree_diff_item();
    let diff_items = tree_diff
        .pointer("/disclosure/max_items")
        .and_then(Value::as_u64)
        .expect("tree/diff declares a disclosure item cap");
    assert!(
        diff_items >= limit(&tree_diff, "max_items"),
        "tree/diff's disclosure item cap {diff_items} must hold limits.max_items"
    );
    let tree = tree_item();
    let items = tree
        .pointer("/disclosure/max_items")
        .and_then(Value::as_u64)
        .expect("tree/list declares a disclosure item cap");
    assert!(
        items >= limit(&tree, "max_items"),
        "tree/list's disclosure item cap {items} must hold limits.max_items"
    );
}

#[test]
fn a_caller_with_no_key_receives_neither() {
    for item in [tree_item(), blob_item(), tree_diff_item(), blob_diff_item()] {
        let disclosure = disclosure(&item);
        let shaped = shape_result(
            DisclosureClass::Public,
            Some(&disclosure),
            json!({"path": "a", "entries": [{"name": "b", "kind": "file"}], "data": "eA=="}),
            disclosure.bounds(),
        );
        assert!(
            matches!(shaped, Ok(Value::Null) | Err(_)),
            "the public tier names no leaf: {shaped:?}"
        );
    }
}
