//! Every shipped init profile states a source (a pinned entry or a host line)
//! for every product slot declared by a shipped bundle runtime. A runtime slot
//! no profile source covers would refuse every launch on a node initialised
//! from that profile, so the gap is caught here rather than at a first launch.

use std::path::{Path, PathBuf};

use ryeos_node_runtime::node_policy::sections::runtime_products::{
    RuntimeProductsPolicy, SlotSource,
};

fn repository_bundles() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

fn yaml_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            yaml_files(&path, found);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yaml")
        {
            found.push(path);
        }
    }
}

/// (runtime item ref, slot id) for every shipped bundle runtime that
/// declares product slots. A runtime is a tool item under a `runtimes` path
/// segment of a bundle's tools tree.
fn shipped_runtime_slots() -> Vec<(String, String)> {
    let mut slots = Vec::new();
    for bundle in std::fs::read_dir(repository_bundles()).unwrap() {
        let tools = bundle.unwrap().path().join(".ryeos/tools");
        let mut files = Vec::new();
        yaml_files(&tools, &mut files);
        for path in files {
            let relative = path.strip_prefix(&tools).unwrap();
            if !relative
                .components()
                .any(|component| component.as_os_str() == "runtimes")
            {
                continue;
            }
            let document: serde_yaml::Value =
                serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
                    .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let Some(declared) = document
                .get("external_product_slots")
                .and_then(serde_yaml::Value::as_sequence)
            else {
                continue;
            };
            let item_ref = format!("tool:{}", relative.with_extension("").display());
            for slot in declared {
                let id = slot["id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{}: slot without an id", path.display()));
                slots.push((item_ref.clone(), id.to_owned()));
            }
        }
    }
    slots
}

#[test]
fn every_shipped_profile_states_a_source_for_every_shipped_runtime_slot() {
    let slots = shipped_runtime_slots();
    assert!(
        slots
            .iter()
            .any(|(item, id)| item == "tool:ryeos/core/runtimes/python/function" && id == "python"),
        "the shipped core Python runtimes declare no slot: {slots:?}"
    );
    let mut profiles = Vec::new();
    yaml_files(
        &repository_bundles().join(".ryeos/node/init/profiles"),
        &mut profiles,
    );
    assert_eq!(
        profiles.len(),
        16,
        "expected exactly the 16 shipped profiles (a new profile must be added here), saw {profiles:?}"
    );
    for path in profiles {
        let profile: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["runtime_products"].clone();
        assert!(
            !section.is_null(),
            "{} has no runtime_products section",
            path.display()
        );
        let policy: RuntimeProductsPolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: runtime_products: {error}", path.display()));
        policy
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        for (runtime, slot) in &slots {
            assert!(
                !matches!(policy.slot_source(runtime, slot), SlotSource::Unstated),
                "{} states no source for slot `{slot}` of `{runtime}`",
                path.display()
            );
        }
    }
}
