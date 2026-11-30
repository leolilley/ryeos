//! Every shipped node init profile states its session spend cap, and a
//! profile that admits hosted principals (other people's sessions) bounds it.
//! Unbounded is a decision a profile writes down, only where hosted admission
//! is off and the operator's own sessions are the only ones that run.

use std::path::PathBuf;

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ai/node/init/profiles")
}

fn profiles() -> Vec<(String, serde_yaml::Value)> {
    let mut out: Vec<(String, serde_yaml::Value)> = std::fs::read_dir(profiles_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .map(|path| {
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let value = serde_yaml::from_str(&text)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            (name, value)
        })
        .collect();
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out
}

#[test]
fn hosted_admission_implies_a_finite_session_spend_cap() {
    let profiles = profiles();
    assert!(!profiles.is_empty(), "no shipped profiles found");
    for (name, profile) in profiles {
        let policies = &profile["policies"];
        let accounting = policies["accounting"]
            .as_mapping()
            .unwrap_or_else(|| panic!("{name}: no accounting section"));
        let cap = accounting
            .get("session_spend_cap_usd_nanos")
            .unwrap_or_else(|| panic!("{name}: session_spend_cap_usd_nanos is not stated"));
        let admission = policies["hosted"]["admission_enabled"]
            .as_bool()
            .unwrap_or_else(|| panic!("{name}: hosted.admission_enabled is not stated"));
        match (admission, cap.as_u64()) {
            (true, Some(value)) => assert!(value > 0, "{name}: a cap of 0 refuses every session"),
            (true, None) => panic!(
                "{name} admits hosted principals but its session spend cap is not finite: {cap:?}"
            ),
            (false, Some(value)) => assert!(value > 0, "{name}: a cap of 0 refuses every session"),
            (false, None) => assert!(
                cap.is_null(),
                "{name}: the cap is neither a number nor null: {cap:?}"
            ),
        }
    }
}
