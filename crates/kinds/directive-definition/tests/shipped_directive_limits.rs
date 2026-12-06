//! Shipped content states spend per unit. Every shipped directive that states
//! a spend limit states it as a unit-keyed map (`limits.spend: {usd: "4"}`),
//! the node's shipped limits config states no retired `spend_usd` default, and
//! every shipped structured-session profile is the current schema and names
//! the unit of the cost it reports.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn bundles_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

fn collect(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.map(|entry| entry.expect("read directory entry")) {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, extension, out);
        } else if path.extension().is_some_and(|ext| ext == extension) {
            out.push(path);
        }
    }
}

/// The YAML front matter between the first two `---` lines, after the signed
/// envelope line.
fn front_matter(content: &str) -> Option<&str> {
    let rest = content
        .strip_prefix("<!-- ryeos:signed:")
        .and_then(|rest| rest.split_once('\n').map(|(_, rest)| rest))
        .unwrap_or(content);
    let rest = rest.trim_start().strip_prefix("---")?;
    rest.split_once("\n---").map(|(yaml, _)| yaml)
}

fn relative(path: &Path) -> String {
    path.strip_prefix(bundles_root())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The shipped directives whose limits state a spend.
const DIRECTIVES_STATING_SPEND: &[&str] = &[
    "directive/.ryeos/directives/ryeos/examples/continuing_research.md",
    "directive/.ryeos/directives/ryeos/examples/summarize_continuation.md",
    "directive/.ryeos/directives/ryeos/threads/thread_summary.md",
    "local-inference/.ryeos/directives/local-inference/examples/qwen3_0_6b_cpu_2048_smoke.md",
    "local-inference/.ryeos/directives/local-inference/examples/qwen3_0_6b_cpu_4096_smoke.md",
];

#[test]
fn every_shipped_directive_states_limits_spend_per_unit() {
    let mut files = Vec::new();
    for bundle in fs::read_dir(bundles_root()).expect("bundles directory") {
        let bundle = bundle.expect("bundle entry").path();
        collect(&bundle.join(".ryeos/directives"), "md", &mut files);
    }
    assert!(!files.is_empty(), "no shipped directive was found");
    let mut stating_spend = BTreeSet::new();
    let mut failures = Vec::new();
    for file in &files {
        let content = fs::read_to_string(file).expect("read directive");
        let Some(yaml) = front_matter(&content) else {
            continue;
        };
        let document: serde_yaml::Value = serde_yaml::from_str(yaml).expect("front matter is YAML");
        let Some(limits) = document.get("limits") else {
            continue;
        };
        if limits.get("spend_usd").is_some() {
            failures.push(format!(
                "{}: states the retired `spend_usd`",
                file.display()
            ));
        }
        // The same typed parse a launch applies to authored limits.
        let spec: Result<ryeos_directive_definition::LimitsSpec, _> =
            serde_yaml::from_value(limits.clone());
        let spec = match spec {
            Ok(spec) => spec,
            Err(error) => {
                failures.push(format!("{}: limits do not parse: {error}", file.display()));
                continue;
            }
        };
        if let Some(spend) = spec.spend {
            stating_spend.insert(relative(file));
            if spend.is_empty() {
                failures.push(format!(
                    "{}: `limits.spend` must name at least one unit",
                    file.display()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let expected: BTreeSet<String> = DIRECTIVES_STATING_SPEND
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    assert_eq!(
        stating_spend, expected,
        "the set of shipped directives that state a spend limit changed"
    );
}

#[test]
fn the_shipped_limits_config_states_no_spend_usd() {
    let mut files = Vec::new();
    for bundle in fs::read_dir(bundles_root()).expect("bundles directory") {
        let bundle = bundle.expect("bundle entry").path();
        collect(&bundle.join(".ryeos/config"), "yaml", &mut files);
    }
    let limits: Vec<&PathBuf> = files
        .iter()
        .filter(|file| file.file_name().is_some_and(|name| name == "limits.yaml"))
        .collect();
    assert!(!limits.is_empty(), "no shipped limits config was found");
    for file in limits {
        let content = fs::read_to_string(file).expect("read limits config");
        let document: serde_yaml::Value = serde_yaml::from_str(&content).expect("limits is YAML");
        for section in ["defaults", "caps"] {
            let Some(section) = document.get(section) else {
                continue;
            };
            assert!(
                section.get("spend_usd").is_none(),
                "{} states the retired `spend_usd`",
                file.display()
            );
            if let Some(spend) = section.get("spend") {
                let spend: ryeos_accounting::AmountSet =
                    serde_yaml::from_value(spend.clone()).expect("spend is a unit map");
                assert!(!spend.is_empty(), "{}", file.display());
            }
        }
    }
}

#[test]
fn every_shipped_profile_is_schema_14_and_claude_code_result_cost_names_a_unit() {
    let mut files = Vec::new();
    for bundle in fs::read_dir(bundles_root()).expect("bundles directory") {
        let bundle = bundle.expect("bundle entry").path();
        collect(&bundle.join(".ryeos/workers"), "json", &mut files);
    }
    let profiles: Vec<&PathBuf> = files
        .iter()
        .filter(|file| {
            file.file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(".profile.json"))
        })
        .collect();
    assert!(
        profiles.len() >= 5,
        "the shipped profiles were not found: {profiles:?}"
    );
    let mut declared_a_cost = 0;
    for file in profiles {
        let profile: serde_json::Value =
            serde_json::from_slice(&fs::read(file).expect("read profile")).expect("profile JSON");
        assert_eq!(profile["schema_version"], 14, "{}", file.display());
        for notification in profile["notifications"].as_array().into_iter().flatten() {
            let declared = &notification["result_cost"];
            if declared.is_null() {
                continue;
            }
            declared_a_cost += 1;
            let unit = declared["unit"]
                .as_str()
                .unwrap_or_else(|| panic!("{}: result_cost names no unit", file.display()));
            ryeos_accounting::validate_unit(unit).expect("the declared unit is a unit");
        }
    }
    assert!(
        declared_a_cost > 0,
        "no shipped profile declares a result cost: the walk is broken"
    );
}
