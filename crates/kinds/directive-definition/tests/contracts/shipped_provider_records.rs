//! Every provider record a bundle ships passes the checks setup applies to it
//! before it lists the provider: it parses as a provider, validates, and has
//! a setup projection. A record that fails is named with its file and reason,
//! so first-run setup never has to say only "N invalid provider definitions".

use std::path::{Path, PathBuf};

use ryeos_directive_definition::ProviderConfig;
use serde_json::Value;

fn shipped_records() -> Vec<PathBuf> {
    let bundles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut records = Vec::new();
    for bundle in std::fs::read_dir(&bundles)
        .expect("bundles directory")
        .flatten()
    {
        let directory = bundle
            .path()
            .join(".ryeos/config/ryeos-runtime/model-providers");
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml" | "yml")
            ) {
                records.push(path);
            }
        }
    }
    records.sort();
    records
}

fn check(path: &Path) -> Result<(), String> {
    let id = path
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or("no file stem")?;
    let text = std::fs::read_to_string(path).map_err(|error| format!("read: {error}"))?;
    let value: Value = serde_yaml::from_str(&text).map_err(|error| format!("not yaml: {error}"))?;
    let provider: ProviderConfig =
        serde_json::from_value(value).map_err(|error| format!("has invalid schema: {error}"))?;
    provider
        .validate(&format!(" for '{id}'"))
        .map_err(|error| format!("{error:#}"))?;
    provider
        .setup_projection(id)
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
}

#[test]
fn every_shipped_provider_record_is_listable_by_setup() {
    let records = shipped_records();
    assert!(!records.is_empty(), "no shipped provider records found");
    let failures: Vec<String> = records
        .iter()
        .filter_map(|path| {
            check(path)
                .err()
                .map(|reason| format!("{}: {reason}", path.display()))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} shipped provider records fail setup's checks:\n{}",
        failures.len(),
        records.len(),
        failures.join("\n")
    );
}

#[test]
fn every_shipped_provider_record_states_whether_its_prices_were_reviewed() {
    for path in shipped_records() {
        let text = std::fs::read_to_string(&path).expect("read record");
        let value: Value = serde_yaml::from_str(&text).expect("record is yaml");
        assert!(
            value.get("reviewed").is_some(),
            "{} has no `reviewed` field",
            path.display()
        );
    }
}

#[test]
fn a_record_without_the_reviewed_field_refuses_to_load_and_names_the_line() {
    let path = shipped_records()
        .into_iter()
        .next()
        .expect("a shipped record");
    let text = std::fs::read_to_string(&path).expect("read record");
    let mut value: Value = serde_yaml::from_str(&text).expect("record is yaml");
    value.as_object_mut().expect("mapping").remove("reviewed");
    let message = ryeos_directive_definition::require_reviewed_field(
        "ryeos-runtime/model-providers/x",
        "bundle",
        &value,
    )
    .expect_err("a record without the field is refused");
    assert!(message.contains("`reviewed: unreviewed`"), "{message}");
    assert!(serde_json::from_value::<ProviderConfig>(value).is_err());
}
