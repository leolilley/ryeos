//! Bundle parity guard: the canonical `bundles/` tree must
//! always load cleanly into the engine the daemon would boot with.
//!
//! If anyone changes a kind schema YAML — adds an unknown step, breaks
//! the tagged-enum resolution shape, drops a required field, fails to
//! re-sign after editing — this test fails before the daemon ever sees
//! the bundle. That's the whole job: a minimal, hermetic, bundle-side
//! drift detector that runs in CI without network or absolute paths.
//!
//! Also asserts correct bundle ownership: engine kinds live in core,
//! workflow kinds live in the knowledge, directive and graph bundles.
//! If someone accidentally moves a kind to the wrong bundle, this catches it.
//!
//! The trusted-signers fixture under `tests/fixtures/trusted_signers/`
//! is the bundle's own signing key — committed alongside the bundle so
//! the test runs from any checkout.

use std::fs;
use std::path::PathBuf;

use ryeos_engine::canonical_ref::CanonicalRef;

use ryeos_engine::composers::ComposerRegistry;
use ryeos_engine::item_resolution::ResolutionRoots;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};
use ryeos_engine::resolution::run_resolution_pipeline;
use ryeos_engine::trust::TrustStore;

fn workspace_root() -> PathBuf {
    ryeos_engine::test_support::workspace_root()
}

fn core_kinds_dir() -> PathBuf {
    workspace_root().join("bundles/core/.ryeos/node/engine/kinds")
}

const WORKFLOW_BUNDLES: [&str; 3] = ["knowledge", "directive", "graph"];

fn workflow_kinds_dirs() -> Vec<PathBuf> {
    WORKFLOW_BUNDLES
        .iter()
        .map(|name| {
            workspace_root()
                .join("bundles")
                .join(name)
                .join(".ryeos/node/engine/kinds")
        })
        .collect()
}

fn live_kinds_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![core_kinds_dir()];
    dirs.extend(workflow_kinds_dirs());
    dirs
}

fn fixture_trust_store() -> TrustStore {
    let trust_store = ryeosd::test_support::fixture_trust_store();
    assert!(
        !trust_store.is_empty(),
        "fixture trust store has no signers — fixture is empty"
    );
    trust_store
}

// ── Bundle ownership assertions ──────────────────────────────────────

#[test]
fn core_bundle_owns_engine_kinds_only() {
    let trust_store = fixture_trust_store();
    let kinds_dir = core_kinds_dir();
    assert!(
        kinds_dir.is_dir(),
        "core kinds dir missing at {}",
        kinds_dir.display()
    );

    let registry = KindRegistry::load_base(&[kinds_dir], &trust_store).expect("core kinds load");

    let kinds: Vec<&str> = registry.kinds().collect();
    for expected in [
        "config", "handler", "parser", "protocol", "service", "node", "tool", "runtime",
    ] {
        assert!(
            registry.contains(expected),
            "core must own `{expected}` kind; got: {:?}",
            kinds
        );
    }

    // Workflow kinds must NOT be in core
    for forbidden in ["directive", "graph", "knowledge"] {
        assert!(
            !registry.contains(forbidden),
            "core must NOT own `{forbidden}` kind — it belongs in a workflow bundle; got: {:?}",
            kinds
        );
    }
}

#[test]
fn workflow_bundles_own_workflow_kinds() {
    let trust_store = fixture_trust_store();
    for (bundle, expected) in [
        ("knowledge", "knowledge"),
        ("directive", "directive"),
        ("graph", "graph"),
    ] {
        let kinds_dir = workspace_root()
            .join("bundles")
            .join(bundle)
            .join(".ryeos/node/engine/kinds");
        assert!(
            kinds_dir.is_dir(),
            "{bundle} kinds dir missing at {}",
            kinds_dir.display()
        );

        // A bundle's kinds can target kinds from sibling bundles (directive
        // launch augmentation targets knowledge), so load them together with
        // core and assert ownership from the bundle's own schema directory.
        KindRegistry::load_base(&live_kinds_dirs(), &trust_store).expect("workflow kinds load");
        let owned: Vec<String> = std::fs::read_dir(&kinds_dir)
            .expect("read kinds dir")
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            owned,
            vec![expected.to_string()],
            "{bundle} must own exactly the `{expected}` kind"
        );
    }
}

// ── Combined load and pipeline tests ─────────────────────────────────

#[test]
fn live_bundle_kind_registry_loads_with_pinned_signer() {
    let trust_store = fixture_trust_store();

    // Load kinds from core and every workflow bundle — that's what the engine does at boot.
    let kinds_dirs = live_kinds_dirs();
    for dir in &kinds_dirs {
        assert!(dir.is_dir(), "kinds dir missing at {}", dir.display());
    }

    let registry = KindRegistry::load_base(&kinds_dirs, &trust_store).unwrap_or_else(|e| {
        panic!("live bundle kind registry failed to load: {e}");
    });

    // Every kind shipped in the live bundles must be present after load.
    for required in ["directive", "graph", "knowledge", "parser", "tool"] {
        assert!(
            registry.contains(required),
            "live bundles missing required kind `{required}`; loaded = {:?}",
            registry.kinds().collect::<Vec<_>>()
        );
    }

    // Directive kind must be executable with extends-chain resolution.
    let directive = registry.get("directive").expect("directive kind present");
    assert!(
        directive.is_executable(),
        "directive kind must be executable"
    );

    let directive_exec = directive
        .execution
        .as_ref()
        .expect("directive kind has execution block");

    let has_extends = directive_exec.delegate.is_some();
    assert!(
        has_extends,
        "directive kind must declare execution.delegate; got {:?}",
        directive_exec.delegate
    );
}

/// Build a `ParserDispatcher` from the live bundles' parser tool
/// descriptors so dispatch goes through the same descriptors the
/// daemon would load at boot.
fn live_parser_dispatcher(trust_store: &TrustStore, kinds: &KindRegistry) -> ParserDispatcher {
    let core_root = workspace_root().join("bundles/core");
    let mut roots = vec![core_root];
    roots.extend(
        WORKFLOW_BUNDLES
            .iter()
            .map(|name| workspace_root().join("bundles").join(name)),
    );
    let (parsers, _dups) = ParserRegistry::load_base(&roots, trust_store, kinds)
        .expect("live bundle parser tools load");
    ParserDispatcher::new(
        parsers,
        ryeos_engine::test_support::load_live_handler_registry(),
    )
}

fn synth_project_with_directive(name: &str, body: &str) -> PathBuf {
    use std::time::SystemTime;
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let project_dir = std::env::temp_dir().join(format!(
        "ryeos_bundle_pipeline_test_{}_{}_{}",
        std::process::id(),
        name,
        nanos
    ));
    let directives_dir = project_dir.join(".ryeos").join("directives").join("test");
    fs::create_dir_all(&directives_dir).unwrap();
    fs::write(directives_dir.join("sample.md"), body).unwrap();
    project_dir
}

fn run_pipeline_against_bundle(directive_body: &str) -> ryeos_engine::resolution::ResolutionOutput {
    let trust_store = fixture_trust_store();

    // Load kinds from core and the workflow bundles — the directive kind lives in directive.
    let kinds_dirs = live_kinds_dirs();
    let kinds = KindRegistry::load_base(&kinds_dirs, &trust_store).expect("live bundle kinds load");
    let parsers = live_parser_dispatcher(&trust_store, &kinds);
    let composers = ComposerRegistry::from_kinds(
        &kinds,
        &ryeos_engine::test_support::load_live_handler_registry(),
    )
    .expect("composer registry derives from live bundle kinds");

    let project_dir = synth_project_with_directive("inline", directive_body);
    let roots = ResolutionRoots::from_flat(
        Some(project_dir.join(".ryeos")),
        vec![],
        ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
        ),
    );
    let item = CanonicalRef::parse("directive:test/sample").unwrap();

    let out = run_resolution_pipeline(&item, &kinds, &parsers, &roots, &trust_store, &composers)
        .expect("pipeline must succeed for an unsigned project directive");

    let _ = fs::remove_dir_all(&project_dir);
    out
}

/// Bundle parity, with teeth: drive `run_resolution_pipeline` end-to-end
/// against the live bundle kind registry, parser tool descriptors, and
/// composer registry. Form A (YAML frontmatter `---`) variant.
#[test]
fn pipeline_runs_against_live_bundle_kinds_form_a() {
    let body = "---\ncategory: \"test\"\nname: sample\n---\n\nHello from Form A.\n";
    let output = run_pipeline_against_bundle(body);
    let composed_body = output
        .composed
        .derived_string("body")
        .expect("the extends-chain composer must populate `body` derived field");
    assert!(
        composed_body.contains("Hello from Form A"),
        "composed body lost: {:?}",
        composed_body
    );
    assert!(
        output.ancestors.is_empty(),
        "no extends declared, ancestor chain must be empty"
    );
}

/// Form B (fenced ```yaml block) variant — same contract, different
/// surface syntax. Ensures the markdown/directive parser tool accepts
/// both forms via the live bundle descriptor.
#[test]
fn pipeline_runs_against_live_bundle_kinds_form_b() {
    let body = "```yaml\ncategory: \"test\"\nname: sample\n```\n\nHello from Form B.\n";
    let output = run_pipeline_against_bundle(body);
    let composed_body = output
        .composed
        .derived_string("body")
        .expect("the extends-chain composer must populate `body` derived field");
    assert!(
        composed_body.contains("Hello from Form B"),
        "composed body lost: {:?}",
        composed_body
    );
}

// ── Effect and workspace `none` declarations ─────────────────────────

#[test]
fn shipped_directive_and_graph_declare_no_direct_effect_or_workspace_where_intended() {
    use ryeos_app::callback_token::{
        THREAD_CEILING_NO_DECLARED_PROJECTION, authorize_thread_ceiling,
    };
    use ryeos_effect_contract::EffectClass;
    use ryeos_engine::kind_registry::{
        EffectClassConstant, EffectClassSource, ProjectedEffectClass, ProjectedWorkspaceAccess,
    };
    use ryeos_state::objects::{
        ThreadEffectCeiling, ThreadWorkloadCeiling, ThreadWorkspaceCeiling,
    };

    let registry = KindRegistry::load_base(&live_kinds_dirs(), &fixture_trust_store())
        .expect("live bundle kind registry loads with the shipped declarations");
    let execution = |kind: &str| {
        registry
            .get(kind)
            .and_then(|schema| schema.execution.as_ref())
            .unwrap_or_else(|| panic!("`{kind}` has no execution block"))
    };
    let bounded = |max_effect_class| ThreadWorkloadCeiling::Bounded {
        max_effect_class,
        workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
    };

    // A directive declares neither a direct effect nor a direct workspace use.
    let directive = execution("directive");
    assert_eq!(
        directive
            .effect_class_ceiling
            .as_ref()
            .map(|d| d.source.clone()),
        Some(EffectClassSource::Constant(
            EffectClassConstant::NoDirectEffect
        ))
    );
    assert_eq!(
        directive
            .project_workspace_access(&serde_json::json!({}))
            .unwrap(),
        ProjectedWorkspaceAccess::NoDirect
    );
    // A graph declares no direct workspace use and keeps its authored
    // effect-class path, so a graph that omits `effects` stays undeclared.
    let graph = execution("graph");
    let graph_effect = graph
        .effect_class_ceiling
        .as_ref()
        .expect("graph effects path");
    assert_eq!(
        graph_effect.source,
        EffectClassSource::Path(vec!["effects".to_owned()])
    );
    assert_eq!(graph_effect.unproven_max, Some(EffectClass::Recorded));
    assert_eq!(
        graph
            .project_workspace_access(&serde_json::json!({}))
            .unwrap(),
        ProjectedWorkspaceAccess::NoDirect
    );
    // The tool kind is unchanged: both declarations are authored paths.
    let tool = execution("tool");
    assert!(matches!(
        tool.effect_class_ceiling.as_ref().map(|d| &d.source),
        Some(EffectClassSource::Path(_))
    ));
    assert_eq!(
        tool.project_workspace_access(&serde_json::json!({}))
            .unwrap(),
        ProjectedWorkspaceAccess::Undeclared
    );

    // Under a Bounded ceiling the directive's declarations pass the
    // projection gates, and a kind that declares nothing is refused.
    let recorded = bounded(ThreadEffectCeiling::Recorded);
    authorize_thread_ceiling(
        &recorded,
        ProjectedEffectClass::NoDirectEffect,
        ProjectedWorkspaceAccess::NoDirect,
    )
    .unwrap();
    authorize_thread_ceiling(
        &recorded,
        ProjectedEffectClass::Undeclared,
        ProjectedWorkspaceAccess::NoDirect,
    )
    .expect_err("an undeclared effect class is refused under a ceiling");
    assert_eq!(
        authorize_thread_ceiling(
            &recorded,
            ProjectedEffectClass::Undeclared,
            ProjectedWorkspaceAccess::Undeclared,
        )
        .unwrap_err()
        .code,
        THREAD_CEILING_NO_DECLARED_PROJECTION
    );
}
