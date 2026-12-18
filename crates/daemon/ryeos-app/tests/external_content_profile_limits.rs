//! The shipped init profiles' `external_content.limits.max_entries`, where a
//! measurement set it below the profile's earlier value.
//!
//! The workflow-class profiles admitted 65536 entries, but a tree's manifest
//! is bounded to 8 MiB and a real node refused 65000 flat entries (8840137
//! bytes) while accepting 20000, about 136 bytes an entry. The profiles now
//! declare the most that bound can hold. The measurement record is
//! `state/ci-small-rows-X-23a-measurement.md` in the plan repository (runs
//! 50058303963 and 50070306703).

use std::path::Path;

const MEASURED_MAX_ENTRIES: u64 = 61_000;
const PROFILES: [&str; 3] = ["development", "contained-workflow", "hosted-workflow"];

fn max_entries(profile: &str) -> u64 {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles")
        .join(format!("{profile}.yaml"));
    let text = lillux::signature::strip_signature_lines(
        &std::fs::read_to_string(&path).expect("read the shipped profile"),
    );
    let document: serde_yaml::Value = serde_yaml::from_str(&text).expect("parse the profile");
    document["policies"]["external_content"]["limits"]["max_entries"]
        .as_u64()
        .expect("the profile declares external_content max_entries")
}

#[test]
fn workflow_class_profiles_declare_the_measured_entry_count() {
    for profile in PROFILES {
        assert_eq!(
            max_entries(profile),
            MEASURED_MAX_ENTRIES,
            "{profile} external_content max_entries"
        );
    }
}
