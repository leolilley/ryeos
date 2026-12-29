//! Disposable fixture source authoring for a retained guest runtime tree.
//!
//! The signed producer graph and its recipe name the guest-runtime relationship
//! the bundle's policy qualifies. The graph retains the exact tree the fixture
//! staged under `products/guest-runtime`; the daemon admits the graph, retains
//! its pinned result and captures the declared product through public
//! services. Nothing here constructs a witness or a qualification.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use lillux::crypto::Ed25519SigningKey;

pub const PRODUCER_REF: &str = "graph:fixtures/build_guest_runtime";
pub const RECIPE_BINDING: &str = "product_recipe";
pub const PRODUCT_NAME: &str = "guest_runtime";
pub const PRODUCT_PATH: &str = "products/guest-runtime";

/// Sign the producer graph and the recipe into `project`, then stage `members`
/// (relative path, bytes, mode) under the product path.
pub fn write_guest_runtime_producer(
    project: &Path,
    signer: &Ed25519SigningKey,
    recipe_source: &str,
    members: &[(&str, &[u8], u32)],
) -> anyhow::Result<()> {
    let graph_path = project.join(".ryeos/graphs/fixtures/build_guest_runtime.yaml");
    let recipe_path = project.join(".ryeos/config/fixtures/guest_runtime_recipe.yaml");
    for path in [&graph_path, &recipe_path] {
        anyhow::ensure!(
            !path.exists(),
            "fixture input already exists: {}",
            path.display()
        );
        std::fs::create_dir_all(path.parent().expect("fixture member parent"))?;
    }
    let graph = r#"version: "1.0.0"
category: fixtures
description: Retain the exact staged guest runtime tree without claiming compiler production
effects: recorded
product_recipe: config:fixtures/guest_runtime_recipe
requires:
  capabilities:
    declared:
      - ryeos.execute.config.fixtures/guest_runtime_recipe
config:
  start: retained
  max_steps: 1
  on_error: fail
  config_schema:
    type: object
    properties: {}
    additionalProperties: false
  nodes:
    retained:
      node_type: return
      output:
        retained_input: guest_runtime
        compiler_produced: false
        consumer_bound: false
"#;
    std::fs::write(
        graph_path,
        lillux::signature::sign_content(graph, signer, "#", None),
    )?;
    std::fs::write(
        recipe_path,
        lillux::signature::sign_content(recipe_source, signer, "#", None),
    )?;
    let root = project.join(PRODUCT_PATH);
    for (relative, bytes, mode) in members {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("member parent"))?;
        std::fs::write(&path, bytes)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))?;
    }
    Ok(())
}
