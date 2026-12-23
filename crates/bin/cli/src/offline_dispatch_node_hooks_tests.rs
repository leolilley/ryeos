//! The repair the `hook_layer_renamed` refusal names, applied as written: the
//! node's hook source renamed to the node layer's item and signed by the
//! command the cure names, run in the node's app root.

use super::tests::Fixture;

const EARLIER: &str = "# ryeos:signed:2026-01-01T00:00:00Z:0:ed25519.x:0\n\
category: ryeos-runtime/hooks\n\
schema: ryeos.hooks.source.v1\n\
operator:\n  requires:\n    capabilities:\n      declared:\n        - ryeos.execute.tool.test/audit\n  \
hooks:\n    - id: audit\n      target: {kind: graph, event: graph_completed}\n      \
result: observation\n      action: {item_id: 'tool:test/audit'}\n";

/// The cure's sign command takes the item ref it names. Run in the app root,
/// the command's project discovery finds the app root's own `.ryeos`, so
/// the item it signs is the node's own file, signed with the CLI signing key,
/// and its hooks are unchanged.
#[test]
fn the_cures_sign_command_signs_the_node_hook_source_and_keeps_its_hooks() {
    ryeos_engine::skip_without_live_bundles!();
    let fixture = Fixture::new();
    let earlier = ryeos_engine::hooks::renamed_node_hooks_file(&fixture.system);
    std::fs::create_dir_all(earlier.parent().unwrap()).unwrap();
    std::fs::write(&earlier, EARLIER).unwrap();

    // The cure as written: rename the file and its top key.
    let node = earlier.with_file_name("node.yaml");
    let cure = ryeos_engine::hooks::hook_layer_renamed_cure(Some(&fixture.system), false);
    assert!(cure.contains(&node.display().to_string()), "{cure}");
    let renamed =
        lillux::signature::strip_signature_lines(EARLIER).replace("\noperator:\n", "\nnode:\n");
    std::fs::remove_file(&earlier).unwrap();
    std::fs::write(&node, &renamed).unwrap();

    let item_ref = ryeos_engine::hooks::NODE_HOOKS_SIGN_COMMAND
        .strip_prefix("ryeos sign ")
        .expect("the cure names `ryeos sign <item>`");
    let report = ryeos_core_tools::actions::sign::run_sign_batch(
        &fixture.system,
        &[item_ref.to_owned()],
        Some(&fixture.system),
        ryeos_core_tools::actions::sign::SignSource::Project,
        &fixture.key,
    )
    .unwrap_or_else(|error| panic!("the cure's sign command failed: {error:#}"));
    assert!(report.is_total_success(), "{report:?}");

    let signed = std::fs::read_to_string(&node).unwrap();
    let first_line = signed.lines().next().unwrap_or_default();
    let operator = lillux::signature::compute_fingerprint(&fixture.key.public_key());
    assert!(
        first_line.contains(&operator),
        "the node hook source is signed by the selected signing key: {first_line}"
    );
    assert_eq!(
        lillux::signature::strip_signature_lines(&signed),
        renamed,
        "signing keeps the node's hooks as they were"
    );
    assert!(!earlier.exists());
}
