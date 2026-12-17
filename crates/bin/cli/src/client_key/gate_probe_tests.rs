//! The authority gate table's probe of the CLI's operator-key check for
//! commands that act on a node's own files: each case is the key the process
//! acts with; the answers must equal the check's `today` cells in the gate
//! table.

use std::collections::BTreeMap;

use super::*;
use ryeos_engine::trust::{SignerRecord, SignerRole, SignerScope, SignerStatus};

const GATE_TABLE: &str = "crates/daemon/ryeos-ui/tests/authority_gate_table.yaml";
const CALLEE: &str = "lifecycle_commands::require_operator_key_for_node_files";

fn recorded() -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(GATE_TABLE);
    let text = std::fs::read_to_string(&path).unwrap();
    let table: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    table["probes"]
        .as_sequence()
        .into_iter()
        .flatten()
        .find(|probe| probe["callee"].as_str() == Some(CALLEE))
        .map(|probe| serde_yaml::from_value(probe["today"].clone()).unwrap())
        .unwrap_or_default()
}

fn record(key: &lillux::crypto::Ed25519SigningKey, status: SignerStatus) -> SignerRecord {
    let mut record = SignerRecord::new(
        &key.verifying_key(),
        "operator",
        SignerRole::Operator,
        SignerScope::operator_default(),
        status,
    );
    record.event = "e".repeat(64);
    record
}

fn cell(result: Result<(), CliError>) -> String {
    match result {
        Ok(()) => "admit".to_owned(),
        Err(error) => {
            let text = error.to_string();
            let code = text
                .split_once(':')
                .map(|(code, _)| code)
                .filter(|code| code.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
                .unwrap_or("untyped");
            format!("refuse:{code}")
        }
    }
}

#[test]
fn the_operator_key_check_answers_as_the_gate_table_records() {
    let node = lillux::crypto::Ed25519SigningKey::from_seed(&[1; 32]);
    let operator = lillux::crypto::Ed25519SigningKey::from_seed(&[2; 32]);
    let other = lillux::crypto::Ed25519SigningKey::from_seed(&[3; 32]);
    let trust = TrustStore::from_registry(
        node.verifying_key(),
        vec![record(&operator, SignerStatus::Active)],
    )
    .unwrap();
    let fp = |key: &lillux::crypto::Ed25519SigningKey| {
        lillux::signature::compute_fingerprint(&key.verifying_key())
    };
    let mut live = BTreeMap::from([
        (
            "operator_key_selected".to_owned(),
            cell(operator_key_required(&fp(&operator), &trust)),
        ),
        (
            "other_key_selected".to_owned(),
            cell(operator_key_required(&fp(&other), &trust)),
        ),
        (
            "node_key_selected".to_owned(),
            cell(operator_key_required(&fp(&node), &trust)),
        ),
    ]);
    // With no key selected the check reads nothing and passes: whoever can
    // run the CLI on the node's files acts as the operator.
    if std::env::var_os(CLIENT_KEY_ENV).is_none() {
        let root = tempfile::tempdir().unwrap();
        live.insert(
            "no_key_selected".to_owned(),
            cell(require_operator_key(root.path())),
        );
    }
    let mut want = recorded();
    if std::env::var_os(CLIENT_KEY_ENV).is_some() {
        want.remove("no_key_selected");
    }
    assert_eq!(
        want,
        live,
        "the gate table's cells for {CALLEE} differ; live cells:\n{}",
        serde_yaml::to_string(&live).unwrap()
    );
}
