//! End to end: a registered bundle's tree is bound at registration, and a
//! native bundle whose files differ from that binding stops the node.
//!
//! Each test starts a real node, stops it, changes a file under a registered
//! bundle root, reseals the initialised state so the completion record does
//! not catch the change first, and starts the node again.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};

use common::DaemonHarness;
use common::fast_fixture::seal_initialized_state;

/// The first registered bundle root under the node's state.
fn a_registered_bundle(state: &Path) -> PathBuf {
    let mut roots: Vec<PathBuf> = std::fs::read_dir(state.join(".ryeos/bundles"))
        .expect("list the registered bundles")
        .map(|entry| entry.expect("bundle entry").path())
        .filter(|path| path.is_dir())
        .collect();
    roots.sort();
    roots.into_iter().next().expect("the node has a bundle")
}

/// The first regular file under `root`, by sorted path.
fn a_regular_file(root: &Path) -> PathBuf {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the bundle directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files.into_iter().next().expect("the bundle has a file")
}

async fn refused_start_after(change: impl FnOnce(&Path), code: &str) {
    let (mut h, _fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {})
        .await
        .expect("the node starts with its bundles bound");
    h.kill_daemon().await.expect("stop the node");

    change(&a_registered_bundle(&h.state_path));
    seal_initialized_state(&h.state_path).expect("reseal the initialised state");

    let error = h
        .respawn_with(|_| {})
        .await
        .expect_err("a bundle that differs from its binding must stop the node");
    let text = format!("{error:#}");
    assert!(text.contains(code), "expected `{code}`, got: {text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_added_to_a_bound_bundle_stops_the_node() {
    refused_start_after(
        |bundle| std::fs::write(bundle.join("planted.txt"), b"planted").expect("plant a file"),
        "bundle_tree_file_unregistered",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_changed_in_a_bound_bundle_stops_the_node() {
    refused_start_after(
        |bundle| {
            let file = a_regular_file(bundle);
            let mut bytes = std::fs::read(&file).expect("read the file");
            bytes.extend_from_slice(b"\n# changed\n");
            std::fs::write(&file, bytes).expect("change the file");
        },
        "bundle_tree_file_changed",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_removed_from_a_bound_bundle_stops_the_node() {
    refused_start_after(
        |bundle| std::fs::remove_file(a_regular_file(bundle)).expect("remove the file"),
        "bundle_tree_file_missing",
    )
    .await;
}
