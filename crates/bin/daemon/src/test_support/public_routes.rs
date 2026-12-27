//! The node's `public_routes` section in a test node: every keyless route is
//! served only once the section names its limits, so a test that plants one
//! names it here.

use std::path::Path;

use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

fn section_path(state_path: &Path) -> std::path::PathBuf {
    state_path.join(".ryeos/node/policies/public_routes.yaml")
}

fn unsigned(text: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Set the limits of the keyless routes in `set` and drop the routes in
/// `remove`, keeping every other route the node's `public_routes` section
/// names (the profile's own keyless routes), and sign the section again.
pub fn edit_public_routes(
    state_path: &Path,
    node: &Ed25519SigningKey,
    set: &[(&str, Option<u64>, u32)],
    remove: &[&str],
) -> anyhow::Result<()> {
    let body = edited_public_routes_body(state_path, set, remove)?;
    std::fs::write(
        section_path(state_path),
        lillux::signature::sign_content(&body, node, "#", None),
    )?;
    Ok(())
}

/// The `public_routes` section as [`edit_public_routes`] would leave it,
/// unsigned and not written: the body of a policy-apply request that makes
/// the same edit.
pub fn edited_public_routes_body(
    state_path: &Path,
    set: &[(&str, Option<u64>, u32)],
    remove: &[&str],
) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(section_path(state_path))?;
    let mut section: Value = serde_yaml::from_str(&unsigned(&text))?;
    let routes = section["routes"]
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("public_routes has no routes map"))?;
    for id in remove {
        routes.remove(*id);
    }
    for (id, daily_bytes, concurrent_max) in set {
        routes.insert(
            (*id).to_owned(),
            json!({ "daily_bytes": daily_bytes, "concurrent_max": concurrent_max }),
        );
    }
    Ok(serde_yaml::to_string(&section)?)
}

/// The ids of the `auth: none` routes planted under `routes_dir`.
fn keyless_routes_in(routes_dir: &Path) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    let Ok(entries) = std::fs::read_dir(routes_dir) else {
        return Ok(ids);
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        let route: Value = serde_yaml::from_str(&unsigned(&std::fs::read_to_string(&path)?))?;
        if route["auth"] == "none"
            && let Some(id) = route["id"].as_str()
        {
            ids.push(id.to_owned());
        }
    }
    Ok(ids)
}

/// Name, with no byte limit and `concurrent_max` 16, every `auth: none` route
/// a test planted in the node's own space or in a bundle under the state path
/// that the section does not name yet, and sign the section again.
pub fn name_planted_keyless_routes(
    state_path: &Path,
    node: &Ed25519SigningKey,
) -> anyhow::Result<Vec<String>> {
    let mut ids = keyless_routes_in(&state_path.join(".ryeos/node/routes"))?;
    if let Ok(bundles) = std::fs::read_dir(state_path.join(".ryeos/bundles")) {
        for bundle in bundles {
            ids.extend(keyless_routes_in(
                &bundle?.path().join(".ryeos/node/routes"),
            )?);
        }
    }
    let text = std::fs::read_to_string(section_path(state_path))?;
    let section: Value = serde_yaml::from_str(&unsigned(&text))?;
    ids.retain(|id| section["routes"].get(id).is_none());
    ids.sort();
    ids.dedup();
    let set: Vec<(&str, Option<u64>, u32)> = ids.iter().map(|id| (id.as_str(), None, 16)).collect();
    edit_public_routes(state_path, node, &set, &[])?;
    Ok(ids)
}
