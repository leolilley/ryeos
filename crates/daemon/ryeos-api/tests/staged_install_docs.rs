//! The shipped reference says what the code does: a remote bundle install and
//! a pull stage the bundle, and nothing is installed while the node runs.
//!
//! Each named doc must carry the staged wording, the receipt text the handlers
//! return (`STAGED_RECEIPT`), and none of the live-install wording it once had.
//! The whole docs bundle is also searched for the live-install phrases.

use std::path::{Path, PathBuf};

use ryeos_node::bundle_staging::STAGED_RECEIPT;

fn knowledge_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/ryeos-docs/.ryeos/knowledge/ryeos/core")
}

/// The doc's text with every run of whitespace collapsed to one space, so a
/// phrase wrapped across lines still matches.
fn flat(relative: &str) -> String {
    let path = knowledge_root().join(relative);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn assert_says(relative: &str, text: &str, phrase: &str) {
    assert!(text.contains(phrase), "{relative} does not say: {phrase}");
}

fn assert_not(relative: &str, text: &str, phrase: &str) {
    assert!(!text.contains(phrase), "{relative} still says: {phrase}");
}

#[test]
fn the_remote_command_reference_says_a_remote_install_stages() {
    let doc = "remote/remote-command-reference.md";
    let text = flat(doc);
    assert_says(doc, &text, STAGED_RECEIPT);
    assert_says(
        doc,
        &text,
        "Nothing is registered and the running node does not change.",
    );
    assert_says(doc, &text, "ryeos node bundle-staging apply");
    assert_says(
        doc,
        &text,
        "`ryeos pull` stages a published bundle the same way.",
    );
    assert_says(
        doc,
        &text,
        "Local `bundle install/remove` require stopped-node authority.",
    );
    for live in [
        "updates live local node state",
        "bumps the local engine-cache generation",
        "writes a signed node-config bundle registration",
        "into the local system space",
    ] {
        assert_not(doc, &text, live);
    }
}

#[test]
fn the_remote_operations_guide_says_a_remote_install_stages() {
    let doc = "remote/remote-operations.md";
    let text = flat(doc);
    assert_says(doc, &text, STAGED_RECEIPT);
    assert_says(
        doc,
        &text,
        "Nothing is registered and the running node does not change.",
    );
    for live in [
        "durably activate the completed tree",
        "never becomes live",
        "No registration is written unless activation succeeds",
    ] {
        assert_not(doc, &text, live);
    }
}

#[test]
fn the_remote_service_reference_says_a_remote_install_stages() {
    let doc = "services/remote.md";
    let text = flat(doc);
    assert_says(
        doc,
        &text,
        "`remote bundle-install` stages the fetched bundle",
    );
    assert_says(doc, &text, "node.bundle.apply-staged");
    assert_not(doc, &text, "live daemon-side installation");
}

#[test]
fn the_identity_model_names_no_live_bundle_install() {
    let doc = "identity-model.md";
    let text = flat(doc);
    assert_says(doc, &text, "a staged bundle applied at start");
    assert_not(doc, &text, "live bundle install");
}

#[test]
fn the_cli_reference_says_a_pull_stages() {
    let doc = "node/cli/daemon-verbs.md";
    let text = flat(doc);
    assert_says(
        doc,
        &text,
        "`ryeos pull <https://host/published/id> --node fp:<node key fingerprint> --expect <record hash> [--allow-internal true]`",
    );
    assert_says(doc, &text, "It is staged, not installed;");
    assert_not(
        doc,
        &text,
        "`ryeos publish <bundle-dir> --key <private-key.pem> --owner <label>`",
    );
}

#[test]
fn no_shipped_doc_describes_a_live_bundle_install() {
    let mut pending = vec![knowledge_root()];
    let mut read = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the docs directory") {
            let path = entry.expect("docs entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "md") {
                let text = std::fs::read_to_string(&path).expect("read a doc");
                let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
                for live in [
                    "live_install_staged_unavailable",
                    "updates live local node state",
                    "live daemon-side installation",
                    "live bundle install",
                ] {
                    assert!(
                        !text.contains(live),
                        "{} still says: {live}",
                        path.display()
                    );
                }
                read += 1;
            }
        }
    }
    assert!(read > 0, "no docs were read");
}
