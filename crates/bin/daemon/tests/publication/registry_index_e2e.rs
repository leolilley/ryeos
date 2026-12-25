//! `service:bundle/registry-index` against a real registry node and a real
//! consumer node: the consumer pins the publisher as a registry, reads what
//! its signed index lists, and the read changes nothing; a pull by name then
//! stages exactly the record the read named, and advances the highest index
//! the consumer has seen, which the read only reports.

use ryeosd::test_support as common;

use common::DaemonHarness;
use serde_json::{Value, json};

use super::publication_pull_cli_e2e::{
    BUNDLE, an_hour_from_now, assert_nothing_staged, field, publish, ryeos, start_publisher,
    start_puller, succeeded,
};

const REGISTRY: &str = "index-pub";

/// Every file under `dir`, with its bytes, in path order.
fn snapshot(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<_> = read.map(|entry| entry.unwrap().path()).collect();
        paths.sort();
        for path in paths {
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push((
                    path.to_string_lossy().into_owned(),
                    std::fs::read(&path).unwrap_or_default(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out
}

/// What the read must leave alone: the highest index seen, the staged
/// bundles and the installed ones.
fn held_state(b: &DaemonHarness) -> Vec<(String, Vec<u8>)> {
    let mut all = Vec::new();
    for dir in [
        ".ryeos/state/registry-index",
        ".ryeos/state/bundle-staging",
        ".ryeos/node/bundles",
    ] {
        all.extend(snapshot(&b.state_path.join(dir)));
    }
    all
}

async fn read_index(b: &DaemonHarness) -> Value {
    let (status, body) = b
        .post_execute("service:bundle/registry-index", ".", json!({}))
        .await
        .expect("post the read");
    assert!(status.is_success(), "{status} {body}");
    body["result"].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_read_lists_the_index_changes_nothing_and_a_pull_stages_the_record_it_named() {
    let (a, _a_fixture) = start_publisher().await;
    let (mut b, _b_fixture) = start_puller().await;
    let shared = publish(&a, &an_hour_from_now());
    let by_name = format!("{BUNDLE}@{}", shared.version);

    succeeded(
        &ryeos(
            &b,
            &[
                "registry",
                "add",
                REGISTRY,
                &format!("http://{}", a.bind),
                "--node",
                &shared.node,
            ],
        ),
        "ryeos registry add",
    );
    b.stop_gracefully().await.expect("stop the consumer");
    b.respawn_with(|_| {}).await.expect("the consumer boots");

    // The read names the published record and what a pull would fetch, and
    // reports the index as newer than any this node has seen.
    let before = held_state(&b);
    let listed = read_index(&b).await;
    assert_eq!(listed["registry"], REGISTRY, "{listed:#}");
    assert_eq!(listed["newer_than_seen"], true, "{listed:#}");
    let entries = listed["entries"].as_array().expect("entries");
    let entry = entries
        .iter()
        .find(|entry| entry["name"] == BUNDLE)
        .unwrap_or_else(|| panic!("the index lists no {BUNDLE}: {listed:#}"));
    assert_eq!(entry["record_hash"], shared.expect.as_str(), "{entry:#}");
    assert_eq!(entry["publication_id"], shared.id.as_str(), "{entry:#}");
    assert_eq!(entry["held"]["state"], "none", "{entry:#}");
    assert_eq!(entry["pull_would"]["action"], "fetch", "{entry:#}");
    let fetched: Vec<&str> = entry["pull_would"]["fetch"]
        .as_array()
        .expect("the fetch list")
        .iter()
        .map(|planned| planned["name"].as_str().unwrap())
        .collect();
    assert_eq!(fetched, vec![BUNDLE], "{entry:#}");

    // It wrote nothing: the highest index seen, the stages and the installed
    // bundles are byte-identical, also though the index is newer, and it
    // answers the same again.
    assert_eq!(held_state(&b), before, "the read changed the node");
    assert_eq!(read_index(&b).await["newer_than_seen"], true);
    assert_nothing_staged(&b);

    // A pull by name stages exactly the record the read named, and advances
    // the highest index seen.
    let answer = succeeded(&ryeos(&b, &["pull", &by_name]), "ryeos pull by name");
    let stages = field(&answer, "stages").as_array().expect("the stages");
    assert_eq!(stages.len(), 1, "{answer:#}");
    assert_eq!(
        *field(&stages[0], "record_hash"),
        entry["record_hash"],
        "{answer:#}"
    );
    assert_ne!(held_state(&b), before, "the pull did not advance the mark");

    // The same index is no longer newer than what the node has seen.
    let after = read_index(&b).await;
    assert_eq!(after["newer_than_seen"], false, "{after:#}");
    assert_eq!(
        after["index_sequence"], listed["index_sequence"],
        "{after:#}"
    );
}
