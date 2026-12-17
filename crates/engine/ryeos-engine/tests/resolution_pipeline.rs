//! Integration tests for the resolution pipeline.
//!
//! Currently exercises the BFS regression for `resolve_references` —
//! the bug where a node visited via a long path before a short one
//! would have its outgoing edges silently dropped because of a
//! visited-set check that ignored depth.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;

use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::composers::ComposerRegistry;
use ryeos_engine::contracts::{InstanceViolationCode, ItemSpace, LogicalProject};
use ryeos_engine::handlers::HandlerRegistry;
use ryeos_engine::item_resolution::ResolutionRoots;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::parsers::ParserRegistry;
use ryeos_engine::parsers::{ParserDescriptor, ParserDispatcher};
use ryeos_engine::resolution::{
    ResolutionError, run_effective_item_pipeline, run_effective_item_pipeline_with_probes,
    run_resolution_pipeline,
};
use ryeos_engine::test_support::load_live_handler_registry;
use ryeos_engine::trust::{TrustStore, TrustedSigner, compute_fingerprint};

fn dispatcher_for_yaml_and_markdown_directive() -> ParserDispatcher {
    use serde_json::json;
    let mk = |handler: &str, parser_config: serde_json::Value| ParserDescriptor {
        version: "1.0.0".into(),
        category: None,
        description: None,
        handler: handler.into(),
        parser_api_version: 1,
        parser_config,
        cache: Default::default(),
        output_schema: ryeos_engine::contracts::ValueShape::any_mapping(),
    };
    let entries = vec![
        (
            "parser:ryeos/core/yaml/yaml".to_string(),
            mk(
                "handler:ryeos/core/yaml-document",
                json!({ "require_mapping": true }),
            ),
        ),
        (
            "parser:ryeos/core/markdown/directive".to_string(),
            mk(
                "handler:ryeos/core/yaml-header-document",
                json!({
                    "require_header": true,
                    "body_field": "body",
                    "forms": [
                        { "kind": "frontmatter", "delimiter": "---" },
                        { "kind": "fenced_block", "language": "yaml" }
                    ]
                }),
            ),
        ),
    ];
    ryeos_engine::test_support::build_parser_dispatcher_from_roots(entries)
}

fn signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[7u8; 32])
}

fn trust_store() -> TrustStore {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let fp = compute_fingerprint(&vk);
    TrustStore::from_signers(vec![TrustedSigner {
        fingerprint: fp,
        verifying_key: vk,
        label: None,
    }])
}

fn tempdir() -> PathBuf {
    use std::time::SystemTime;
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rye_resolution_test_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sign_yaml(yaml: &str) -> String {
    // Inject the now-mandatory composed_value_contract for kind
    // schemas that don't exercise contract semantics.
    let is_kind_schema = yaml.contains("kind-schema") || yaml.contains("location:");
    let mut yaml_owned = yaml.to_string();
    if is_kind_schema {
        if !yaml_owned.contains("composed_value_contract") {
            yaml_owned.push_str("composed_value_contract:\n  root_type: mapping\n  required: {}\n");
        }
        if !yaml_owned.contains("composer:") {
            yaml_owned.push_str("composer: handler:ryeos/core/identity\n");
        }
        if !yaml_owned.contains("effective_trust:") {
            yaml_owned.push_str("effective_trust:\n  include_references: false\n");
        }
    }
    lillux::signature::sign_content(&yaml_owned, &signing_key(), "#", None)
}

/// Sign a YAML body so it parses both as a signed item *and* as data —
/// the signature is a `#` comment line, the body below it is real YAML.
fn write_signed_yaml(path: &Path, yaml: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, sign_yaml(yaml)).unwrap();
}

fn forge_signature_bytes_but_keep_trusted_fingerprint(content: &str) -> String {
    let mut lines = content.lines();
    let sig_line = lines.next().expect("signed content has signature line");
    let rest = lines.collect::<Vec<_>>().join("\n");
    let mut parts = sig_line.split(':').collect::<Vec<_>>();
    assert!(
        parts.len() >= 6,
        "unexpected signature line shape: {sig_line}"
    );
    let sig_idx = parts.len() - 2;
    parts[sig_idx] =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    format!("{}\n{}\n", parts.join(":"), rest)
}

const NODE_SCHEMA: &str = "\
location:
  directory: nodes
resolution:
  - step: resolve_references
    field: refs
    max_depth: 3
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: node_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
";

fn write_node_schema(kinds_dir: &Path) {
    let dir = kinds_dir.join("node");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("node.kind-schema.yaml"), sign_yaml(NODE_SCHEMA)).unwrap();
}

/// Regression for the BFS-on-references bug: when DFS reaches a node via
/// a long branch first (root→A→X→C at depth 3), a global visited-set
/// would lock C and skip its children, so root→B→C never expands C→D.
///
/// The fix tracks `best_depth_seen` per node and re-enters when a
/// shorter path arrives — the only way edges that were truncated by
/// `max_depth` last time can ever be discovered.
#[test]
fn references_bfs_does_not_drop_edges_on_long_path_first() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_node_schema(&kinds_dir);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    let nodes_dir = project_dir.join(".ryeos").join("nodes");

    // Root deliberately lists A *before* B so DFS climbs A→X→C (depth 3)
    // before it ever sees B→C (depth 2). Without the fix, C would be
    // marked visited at depth 3 and the recursion into B→C would skip
    // C's children entirely, dropping C→D.
    write_signed_yaml(
        &nodes_dir.join("root.yaml"),
        "refs:\n  - node:a\n  - node:b\n",
    );
    write_signed_yaml(&nodes_dir.join("a.yaml"), "refs:\n  - node:x\n");
    write_signed_yaml(&nodes_dir.join("x.yaml"), "refs:\n  - node:c\n");
    write_signed_yaml(&nodes_dir.join("b.yaml"), "refs:\n  - node:c\n");
    write_signed_yaml(&nodes_dir.join("c.yaml"), "refs:\n  - node:d\n");
    write_signed_yaml(&nodes_dir.join("d.yaml"), "refs: []\n");

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let _ = ItemSpace::Project;

    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let item = CanonicalRef::parse("node:root").unwrap();

    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind node kind");
    let output = run_resolution_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect("resolution pipeline succeeded");

    let edges: Vec<(String, String)> = output
        .references_edges
        .iter()
        .map(|e| (e.from_ref.clone(), e.to_ref.clone()))
        .collect();

    let has = |from: &str, to: &str| edges.iter().any(|(f, t)| f == from && t == to);

    assert!(has("node:root", "node:a"), "missing root→a in {edges:?}");
    assert!(has("node:root", "node:b"), "missing root→b in {edges:?}");
    assert!(has("node:a", "node:x"), "missing a→x in {edges:?}");
    assert!(has("node:x", "node:c"), "missing x→c in {edges:?}");
    assert!(has("node:b", "node:c"), "missing b→c in {edges:?}");
    // The regression target: c→d must be present despite C being first
    // visited via the long branch.
    assert!(
        has("node:c", "node:d"),
        "regression: c→d edge dropped because C was first visited via the longer A→X→C branch; edges = {edges:?}"
    );
}

#[test]
fn trusted_fingerprint_with_bogus_signature_is_rejected() {
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_node_schema(&kinds_dir);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    let nodes_dir = project_dir.join(".ryeos").join("nodes");
    fs::create_dir_all(&nodes_dir).unwrap();
    let valid = sign_yaml("refs: []\n");
    fs::write(
        nodes_dir.join("root.yaml"),
        forge_signature_bytes_but_keep_trusted_fingerprint(&valid),
    )
    .unwrap();

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = ParserDispatcher::new(
        ParserRegistry::from_entries(vec![]),
        Arc::new(HandlerRegistry::empty()),
    );
    let trust = trust_store();
    let item = CanonicalRef::parse("node:root").unwrap();
    let composers = ComposerRegistry::new();

    let err = run_resolution_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect_err("bogus signature for trusted fingerprint must fail resolution");
    assert!(
        matches!(err, ResolutionError::IntegrityFailure { .. }),
        "expected integrity failure, got {err:?}"
    );
}

const DIRECTIVE_SCHEMA: &str = "\
location:
  directory: directives
resolution: []
formats:
  - extensions: [\".md\"]
    parser: parser:ryeos/core/markdown/directive
    signature:
      prefix: \"<!--\"
      suffix: \"-->\"
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  thread_profile:
    name: directive_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
  delegate:
    via: runtime_registry
";

/// Regression: the bytes the parser sees and the bytes the envelope
/// binds and ships in `raw_content` MUST be byte-identical. Before the
/// fix, `load_item_at` stripped via the generic `strip_signature_lines`
/// helper, which removes any `# ryeos:signed:...` line regardless of
/// envelope. For a markdown directive (envelope `<!-- ... -->`), a
/// `# ryeos:signed:...` literal in the BODY is just text — the parser
/// keeps it, and the resolution payload must too.
#[test]
fn raw_content_uses_envelope_aware_strip_for_markdown() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    let dir = kinds_dir.join("directive");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("directive.kind-schema.yaml"),
        sign_yaml(DIRECTIVE_SCHEMA),
    )
    .unwrap();

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    let directives_dir = project_dir.join(".ryeos").join("directives").join("test");
    fs::create_dir_all(&directives_dir).unwrap();
    // Unsigned markdown directive whose BODY contains a literal that
    // looks like a `#`-envelope signature line. The directive's own
    // envelope is `<!-- ... -->`, so this line is body text, not a
    // signature.
    let body = "---\n\
                name: test/sample\n\
                ---\n\
                \n\
                pre-marker\n\
                # ryeos:signed:fake-not-a-real-sig\n\
                post-marker\n";
    fs::write(directives_dir.join("sample.md"), body).unwrap();

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers = ComposerRegistry::from_kinds(&kinds, &handlers)
        .expect("from_kinds must bind directive kind");
    let item = CanonicalRef::parse("directive:test/sample").unwrap();

    let output = run_resolution_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect("pipeline must succeed for unsigned markdown directive");

    assert!(
        output
            .root
            .raw_content
            .contains("# ryeos:signed:fake-not-a-real-sig"),
        "envelope-aware strip must NOT remove a `#`-prefixed line from a markdown body \
         (envelope is `<!-- ... -->`); raw_content = {:?}",
        output.root.raw_content
    );
    assert!(output.root.raw_content.contains("pre-marker"));
    assert!(output.root.raw_content.contains("post-marker"));
}

// ── Slice 2: Post-composition instance validation ────────────────

/// Helper: a "tool" kind schema whose composed_value_contract requires a
/// `mode` field as a string enum and an optional `timeout` integer.
const TOOL_SCHEMA_WITH_CONTRACT: &str = "\
location:
  directory: tools
resolution: []
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
effective_trust:
  include_references: false
composed_value_contract:
  root_type: mapping
  required:
    mode: { type: single, prim: string, enum: [cli_exec, daemon_ui] }
  optional:
    timeout: { type: single, prim: integer }
    extra: { type: single, prim: string }
  strict_fields: warn
";

fn write_tool_schema(kinds_dir: &Path, schema: &str) {
    let dir = kinds_dir.join("tool");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("tool.kind-schema.yaml"), sign_yaml(schema)).unwrap();
}

fn write_tool_item(tools_dir: &Path, name: &str, body: &str) {
    fs::create_dir_all(tools_dir).unwrap();
    fs::write(tools_dir.join(format!("{name}.py")), sign_yaml(body)).unwrap();
}

#[test]
fn composition_violation_returns_typed_resolution_error() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_tool_schema(&kinds_dir, TOOL_SCHEMA_WITH_CONTRACT);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    // Item is missing the required `mode` field.
    let tools_dir = project_dir.join(".ryeos").join("tools");
    write_tool_item(&tools_dir, "my_tool", "name: my_tool\nbody: hello\n");

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind tool kind");
    let item = CanonicalRef::parse("tool:my_tool").unwrap();

    let err = run_effective_item_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect_err("pipeline should fail on contract violation");

    match &err {
        ResolutionError::ComposedValueContractViolation { kind, report, .. } => {
            assert_eq!(kind, "tool");
            assert_eq!(report.errors.len(), 1);
            assert_eq!(
                report.errors[0].code,
                InstanceViolationCode::MissingRequiredField
            );
            assert!(report.errors[0].path.contains("mode"));
        }
        other => panic!("expected ComposedValueContractViolation, got: {other}"),
    }
}

#[test]
fn nested_violation_reports_dotted_path() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();

    // Schema with nested mapping requirement on `launch.mode`.
    let schema = "\
location:
  directory: tools
resolution: []
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
effective_trust:
  include_references: false
composed_value_contract:
  root_type: mapping
  required:
    launch:
      type: single
      prim: mapping
      contract:
        root_type: mapping
        required:
          mode: { type: single, prim: string, enum: [cli_exec, daemon_ui] }
        optional: {}
  optional: {}
";
    write_tool_schema(&kinds_dir, schema);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    // Item has `launch.mode` as an invalid enum value.
    let tools_dir = project_dir.join(".ryeos").join("tools");
    write_tool_item(
        &tools_dir,
        "my_tool",
        "name: my_tool\nlaunch:\n  mode: web_server\n",
    );

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind tool kind");
    let item = CanonicalRef::parse("tool:my_tool").unwrap();

    let err = run_effective_item_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect_err("pipeline should fail on enum mismatch");

    match &err {
        ResolutionError::ComposedValueContractViolation { report, .. } => {
            assert_eq!(report.errors.len(), 1);
            assert_eq!(report.errors[0].code, InstanceViolationCode::EnumMismatch);
            assert_eq!(report.errors[0].path, "launch.mode");
        }
        other => panic!("expected ComposedValueContractViolation, got: {other}"),
    }
}

#[test]
fn valid_composition_passes_through() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_tool_schema(&kinds_dir, TOOL_SCHEMA_WITH_CONTRACT);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    // Item has all required fields with valid values.
    let tools_dir = project_dir.join(".ryeos").join("tools");
    write_tool_item(
        &tools_dir,
        "ok_tool",
        "name: ok_tool\nmode: cli_exec\ntimeout: 30\n",
    );

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind tool kind");
    let item = CanonicalRef::parse("tool:ok_tool").unwrap();

    let output = run_effective_item_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect("pipeline should succeed for valid composition");

    // Verify the composed value is accessible.
    assert!(output.composed.composed.is_object());
    assert_eq!(output.composed.composed["mode"], "cli_exec");
}

#[test]
fn effective_item_with_probes_accepts_non_executable_data_kind() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_tool_schema(&kinds_dir, TOOL_SCHEMA_WITH_CONTRACT);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();
    let tools_dir = project_dir.join(".ryeos").join("tools");
    write_tool_item(
        &tools_dir,
        "bound_data",
        "name: bound_data\nmode: cli_exec\n",
    );

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers = ComposerRegistry::from_kinds(&kinds, &handlers)
        .expect("from_kinds must bind the data kind");
    let item = CanonicalRef::parse("tool:bound_data").unwrap();

    let executable_error =
        run_resolution_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
            .expect_err("the test kind deliberately has no execution block");
    assert!(matches!(
        executable_error,
        ResolutionError::KindNotExecutable { .. }
    ));

    let (output, _probes) = run_effective_item_pipeline_with_probes(
        &item, &kinds, &parsers, &roots, &trust, &composers,
    )
    .expect("a bound data item must resolve through the effective-item pipeline");
    assert_eq!(output.composed.composed["mode"], "cli_exec");
}

#[test]
fn warnings_do_not_block_effective_item() {
    ryeos_engine::skip_without_live_bundles!();
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    write_tool_schema(&kinds_dir, TOOL_SCHEMA_WITH_CONTRACT);

    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    // Item has `strict_fields: warn` on the contract, so an unknown
    // field should produce warnings but NOT errors.
    let tools_dir = project_dir.join(".ryeos").join("tools");
    write_tool_item(
        &tools_dir,
        "warn_tool",
        "name: warn_tool\nmode: cli_exec\nunknown_field: surprise\n",
    );

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind tool kind");
    let item = CanonicalRef::parse("tool:warn_tool").unwrap();

    // Pipeline should succeed because the unknown field is a warning,
    // not an error. (We can't inspect warnings from the pipeline
    // output — they don't block — so we just assert success.)
    let output = run_effective_item_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect("pipeline should succeed: unknown field is a warning");

    assert_eq!(output.composed.composed["mode"], "cli_exec");
}

/// A retired publisher's items resolve only when the node held their
/// content at retirement. Resolution verifies each item itself, so it has
/// to apply the holdings rule: a signed, trusted-key item planted after
/// retirement is refused, and a held one still resolves.
#[test]
fn retired_publisher_resolves_only_held_content() {
    ryeos_engine::skip_without_live_bundles!();
    use ryeos_engine::contracts::SignatureEnvelope;
    use ryeos_engine::trust::{
        RetiredHoldings, SignerRecord, SignerRole, SignerScope, SignerStatus, held_content_digests,
    };

    let kinds_dir = tempdir();
    write_node_schema(&kinds_dir);
    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();

    let publisher = Ed25519SigningKey::from_seed(&[11u8; 32]);
    let publisher_vk = publisher.verifying_key();
    let publisher_fp = compute_fingerprint(&publisher_vk);
    let node_vk = Ed25519SigningKey::from_seed(&[12u8; 32]).verifying_key();
    let mut record = SignerRecord::new(
        &publisher_vk,
        "retired publisher",
        SignerRole::Publisher,
        SignerScope::everywhere(),
        SignerStatus::Retired,
    );
    record.event = "e".repeat(64);

    let project_dir = tempdir();
    let nodes_dir = project_dir.join(".ryeos").join("nodes");
    fs::create_dir_all(&nodes_dir).unwrap();
    let held = lillux::signature::sign_content("refs: []\n", &publisher, "#", None);
    let planted =
        lillux::signature::sign_content("refs: []\nplanted: true\n", &publisher, "#", None);
    fs::write(nodes_dir.join("held.yaml"), &held).unwrap();
    fs::write(nodes_dir.join("planted.yaml"), &planted).unwrap();

    let envelope = SignatureEnvelope {
        prefix: "#".to_owned(),
        suffix: None,
        after_shebang: false,
    };
    let trust = TrustStore::from_registry(node_vk, vec![record])
        .unwrap()
        .with_retired_holdings(RetiredHoldings::new(
            &publisher_fp,
            held_content_digests(&held, &envelope),
        ));

    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    // Held content resolves all the way, so it needs the real parser and
    // composer the node uses.
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let handlers = load_live_handler_registry();
    let composers =
        ComposerRegistry::from_kinds(&kinds, &handlers).expect("from_kinds must bind node kind");

    let held_ref = CanonicalRef::parse("node:held").unwrap();
    run_resolution_pipeline(&held_ref, &kinds, &parsers, &roots, &trust, &composers)
        .expect("content held at retirement still resolves");

    let planted_ref = CanonicalRef::parse("node:planted").unwrap();
    let err = run_resolution_pipeline(&planted_ref, &kinds, &parsers, &roots, &trust, &composers)
        .expect_err("content signed after retirement must not resolve");
    let ResolutionError::IntegrityFailure { reason, .. } = &err else {
        panic!("expected an integrity failure, got {err:?}");
    };
    assert!(
        reason.contains("trust_signer_retired_unheld"),
        "unexpected refusal: {reason}"
    );
}

// ── Source contract: refused before composition ──────────────────

const NODE_SCHEMA_WITH_SOURCE_CONTRACT: &str = "\
location:
  directory: nodes
resolution:
  - step: resolve_references
    field: refs
    max_depth: 3
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
source_value_contract:
  root_type: mapping
  required:
    owner: { type: single, prim: string }
";

const LAYERED_SCHEMA_WITH_SOURCE_CONTRACT: &str = "\
location:
  directory: layers
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/extends-chain
resolution:
  - step: resolve_extends_chain
    field: extends
    max_depth: 4
composer_config:
  extends_field: extends
  fields:
    - name: layout
      strategy: replace_root_last
      expect_value_type: mapping
      required: true
source_value_contract:
  root_type: mapping
  required:
    owner: { type: single, prim: string }
composed_value_contract:
  root_type: mapping
  required:
    layout:
      type: single
      prim: mapping
    region:
      type: single
      prim: string
  optional:
    owner:
      type: single
      prim: string
    extends:
      type: union
      prims: [string, \"null\"]
";

fn source_violation_for(
    kind_name: &str,
    schema: &str,
    root_ref: &str,
    items: &[(&str, &str, &str)],
) -> ResolutionError {
    let project_dir = tempdir();
    let kinds_dir = tempdir();
    let dir = kinds_dir.join(kind_name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(format!("{kind_name}.kind-schema.yaml")),
        sign_yaml(schema),
    )
    .unwrap();
    let kinds = KindRegistry::load_base(&[kinds_dir], &trust_store()).unwrap();
    for (directory, name, body) in items {
        write_signed_yaml(
            &project_dir
                .join(".ryeos")
                .join(directory)
                .join(format!("{name}.yaml")),
            body,
        );
    }
    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        LogicalProject::Absent(ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered),
    );
    let parsers = dispatcher_for_yaml_and_markdown_directive();
    let trust = trust_store();
    let handlers = load_live_handler_registry();
    let composers = ComposerRegistry::from_kinds(&kinds, &handlers).expect("composer binds");
    let item = CanonicalRef::parse(root_ref).unwrap();
    run_effective_item_pipeline(&item, &kinds, &parsers, &roots, &trust, &composers)
        .expect_err("a source value that breaks the contract is refused")
}

fn assert_source_violation(err: ResolutionError, item: &str) {
    match &err {
        ResolutionError::SourceValueContractViolation {
            item_ref,
            layer,
            report,
            ..
        } => {
            assert_eq!(item_ref, item, "the refusal names the item");
            assert_eq!(*layer, ItemSpace::Project, "the refusal names the layer");
            assert_eq!(report.errors.len(), 1);
            assert_eq!(
                report.errors[0].code,
                InstanceViolationCode::MissingRequiredField
            );
            assert!(
                report.errors[0].path.contains("owner"),
                "the refusal names the field: {:?}",
                report.errors[0].path
            );
            let text = err.to_string();
            assert!(
                text.contains(item) && text.contains("project layer"),
                "{text}"
            );
        }
        other => panic!("expected SourceValueContractViolation, got: {other}"),
    }
}

#[test]
fn a_source_violation_on_the_root_is_refused_with_the_source_code() {
    ryeos_engine::skip_without_live_bundles!();
    let err = source_violation_for(
        "node",
        NODE_SCHEMA_WITH_SOURCE_CONTRACT,
        "node:root",
        &[("nodes", "root", "refs: []\n")],
    );
    assert_source_violation(err, "node:root");
}

#[test]
fn a_source_violation_on_a_reference_is_refused_with_the_source_code() {
    ryeos_engine::skip_without_live_bundles!();
    let err = source_violation_for(
        "node",
        NODE_SCHEMA_WITH_SOURCE_CONTRACT,
        "node:root",
        &[
            ("nodes", "root", "owner: me\nrefs:\n  - node:child\n"),
            ("nodes", "child", "refs: []\n"),
        ],
    );
    assert_source_violation(err, "node:child");
}

#[test]
fn a_source_violation_on_an_ancestor_is_refused_with_the_source_code() {
    ryeos_engine::skip_without_live_bundles!();
    let err = source_violation_for(
        "layer",
        LAYERED_SCHEMA_WITH_SOURCE_CONTRACT,
        "layer:top",
        &[
            (
                "layers",
                "top",
                "owner: me\nextends: layer:base\nlayout: {}\n",
            ),
            ("layers", "base", "layout: {}\n"),
        ],
    );
    assert_source_violation(err, "layer:base");
}

#[test]
fn a_source_valid_item_that_breaks_the_composed_contract_keeps_the_composed_code() {
    ryeos_engine::skip_without_live_bundles!();
    let err = source_violation_for(
        "layer",
        LAYERED_SCHEMA_WITH_SOURCE_CONTRACT,
        "layer:top",
        &[("layers", "top", "owner: me\nlayout: {}\n")],
    );
    assert!(
        matches!(err, ResolutionError::ComposedValueContractViolation { .. }),
        "got: {err}"
    );
}
