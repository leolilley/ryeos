use std::collections::BTreeMap;

use ryeos_bundle::requirements::MISSING_DEPENDENCY;
use ryeos_engine::bundle_requirement::BundleRequirement;
use ryeos_engine::trust::{BundleLane, IndexEntry, IndexLane};
use serde_json::json;

use super::registry_index::{INDEX_TOO_LARGE, Judged, entry_view, refuse_too_large};
use ryeos_node_runtime::node_config_source::BundleRecord;

const NODE: &str = "nodefp";
const PUBLISHER: &str = "fp:pinned";

fn entry(name: &str, version: &str, hash: char, requires: &[(&str, &str)]) -> IndexEntry {
    IndexEntry {
        lane: IndexLane::Publication,
        id: hash.to_string().repeat(32),
        record_hash: hash.to_string().repeat(64),
        name: name.to_owned(),
        version: version.to_owned(),
        publisher: PUBLISHER.to_owned(),
        requires: requires
            .iter()
            .map(|(name, version)| BundleRequirement {
                name: (*name).to_owned(),
                version: (*version).to_owned(),
            })
            .collect(),
        not_after: "2030-01-01T00:00:00Z".to_owned(),
    }
}

/// A publication-lane marker for the bundle this node holds.
fn marker(version: &str, hash: char) -> Option<BundleRecord> {
    registration(Some(BundleLane::publication(
        PUBLISHER,
        hash.to_string().repeat(64),
        NODE,
        version,
    )))
}

/// The record a node holds for `demo`, with the lane marker it was written with.
fn registration(lane: Option<BundleLane>) -> Option<BundleRecord> {
    Some(BundleRecord {
        name: "demo".to_owned(),
        lane,
        path: "/bundles/demo".into(),
        source_file: "/nodes/bundles/demo.yaml".into(),
    })
}

fn judged<'a>(
    entries: &'a [IndexEntry],
    installed: &'a BTreeMap<String, ryeos_bundle::requirements::Installed>,
    is_pinned: &'a dyn Fn(&str) -> bool,
) -> Judged<'a> {
    Judged {
        node_fingerprint: NODE,
        sequence: 5,
        entries,
        installed,
        is_pinned,
    }
}

/// The node holds the first entry's name at an older version and the second's
/// at the listed record, and holds nothing of the third, which requires a
/// bundle the index does not list.
#[test]
fn each_entry_names_what_the_node_holds_and_what_a_pull_would_do() {
    let entries = [
        entry("notes", "1.1.0", 'a', &[]),
        entry("files", "2.0.0", 'b', &[]),
        entry("chat", "1.0.0", 'c', &[("ghost", "^1")]),
    ];
    let installed = BTreeMap::new();
    let pinned = |publisher: &str| publisher == PUBLISHER;
    let judged = judged(&entries, &installed, &pinned);

    let first = entry_view(&judged, &entries[0], marker("1.0.0", '1'), &[]).unwrap();
    assert_eq!(
        first["held"],
        json!({"state": "other_version", "version": "1.0.0"})
    );
    assert_eq!(
        first["pull_would"],
        json!({"action": "update", "from_version": "1.0.0", "to_version": "1.1.0"})
    );
    assert_eq!(first["record_hash"], json!("a".repeat(64)));

    let second = entry_view(&judged, &entries[1], marker("2.0.0", 'b'), &[]).unwrap();
    assert_eq!(
        second["held"],
        json!({"state": "this_record", "version": "2.0.0"})
    );
    assert_eq!(
        second["pull_would"],
        json!({"action": "already_current", "version": "2.0.0"})
    );

    let third = entry_view(&judged, &entries[2], None, &[]).unwrap();
    assert_eq!(third["held"], json!({"state": "none"}));
    assert_eq!(third["pull_would"]["action"], json!("refused"));
    assert_eq!(third["pull_would"]["code"], json!(MISSING_DEPENDENCY));
}

#[test]
fn a_name_not_held_lists_the_bundles_a_pull_would_fetch_dependencies_first() {
    let entries = [
        entry("notes", "1.0.0", 'a', &[("base", "^1")]),
        entry("base", "1.2.0", 'b', &[]),
    ];
    let installed = BTreeMap::new();
    let pinned = |publisher: &str| publisher == PUBLISHER;
    let judged = judged(&entries, &installed, &pinned);

    let view = entry_view(&judged, &entries[0], None, &[]).unwrap();
    assert_eq!(view["pull_would"]["action"], json!("fetch"), "{view}");
    let fetched: Vec<_> = view["pull_would"]["fetch"]
        .as_array()
        .unwrap()
        .iter()
        .map(|planned| planned["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(fetched, vec!["base", "notes"]);
}

/// The read answers what a plain pull does: a rollback of a held name is
/// refused with the update rules' own code, a native install is named, and a
/// native-lane entry is refused as the pull refuses it.
#[test]
fn a_pull_the_update_rules_refuse_is_listed_with_their_code() {
    let entries = [entry("notes", "0.9.0", 'a', &[])];
    let installed = BTreeMap::new();
    let pinned = |publisher: &str| publisher == PUBLISHER;
    let judged = judged(&entries, &installed, &pinned);

    let rollback = entry_view(&judged, &entries[0], marker("1.0.0", '1'), &[]).unwrap();
    assert_eq!(rollback["pull_would"]["action"], json!("refused"));
    assert_eq!(
        rollback["pull_would"]["code"],
        json!(ryeos_bundle::update::UPDATE_ROLLBACK_REFUSED)
    );

    let native_held = entry_view(&judged, &entries[0], registration(None), &[]).unwrap();
    assert_eq!(native_held["held"], json!({"state": "native"}));
    assert_eq!(
        native_held["pull_would"]["code"],
        json!("bundle_name_held_by_native_lane")
    );

    let mut native_entry = entries[0].clone();
    native_entry.lane = IndexLane::Native;
    let native = entry_view(&judged, &native_entry, None, &[]).unwrap();
    assert_eq!(native["lane"], json!("native"));
    assert_eq!(
        native["pull_would"]["code"],
        json!("index_lane_unsupported")
    );
}

/// An index of more than 512 entries is refused with its own code, naming the
/// registry and the count; 512 is answered.
#[test]
fn an_index_of_more_than_512_entries_is_refused_and_512_is_answered() {
    assert!(refuse_too_large("main", 512).is_ok());
    match refuse_too_large("main", 513) {
        Err(crate::handler_error::HandlerError::Structured { code, status, body }) => {
            assert_eq!(code, INDEX_TOO_LARGE);
            assert_eq!(status, 422);
            let text = body["error"].as_str().unwrap();
            assert!(text.contains("main") && text.contains("513"), "{text}");
        }
        other => panic!("not refused as too large: {other:?}"),
    }
}
