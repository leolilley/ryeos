//! `ConfigResolveHandler` — claims the top-level `config_resolve`
//! block on a tool/runtime item.
//!
//! Mirrors Python `PrimitiveExecutor._resolve_tool_config` /
//! `_resolve_single_config` / `_deep_merge_config` (see
//! `ryeos/ryeos/executor/primitive_executor.py` lines 1125-1229) and the
//! driver wiring at lines 257-285:
//!
//!   * On the root chain element (`chain[0]` / `current_index == 0`):
//!     write the fully resolved config under
//!     `ctx.params["resolved_config"]` so the tool body receives it.
//!   * On non-root chain elements (runtime / primitive hops):
//!     extract `defaults` + per-tool overrides
//!     (`tools.<root_item_id>`), filter to keys in
//!     (universal `{"timeout"}` ∪ this element's `execution_params`),
//!     and set in `ctx.params` only if not already present (caller
//!     wins).
//!
//! Ordinary single/multi Config loading retains its configured unsigned
//! behavior and parser dispatch. `strict_signed_project_bundle` is a separate
//! fail-closed authority path: it reads one exact signed source-bundle Config
//! from the admitted project generation and never merges overlays.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::canonical_ref::CanonicalRef;
use crate::config_loading::{ConfigLoadContext, ConfigSpec, resolve_config_spec};
use crate::error::EngineError;
use crate::execution_policy::{
    ExecutionPolicyResolver, PolicySourceKind, value_has_execution_policy_shape,
};
use crate::runtime::{CompileContext, RuntimeHandler};

pub const KEY: &str = "config_resolve";

/// Universal execution-config keys allowed on every runtime element,
/// regardless of its declared `execution_params`.
const UNIVERSAL_EXEC_KEYS: &[&str] = &["timeout", "cancellation_mode", "cancellation_grace_secs"];

/// `config_resolve` block accepts either a single spec or a list of
/// specs (Python parity — `_resolve_tool_config` switches on type).
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigResolveSpec {
    Single {
        spec: ConfigSpec,
    },
    Multi {
        specs: Vec<ConfigSpec>,
    },
    /// One exact source-bundle Config from the admitted project generation.
    /// Unlike ordinary config resolution, absence, unsigned content, a signer
    /// mismatch, or missing project-content authority is fatal.
    StrictSignedProjectBundle {
        bundle_name: String,
        config_path: String,
    },
    /// The installed bundles' Config `config_path` (under `config/`),
    /// overridden only by a node-space file, every layer verified against the
    /// node trust store. A project file is never read. An unsigned, tampered
    /// or untrusted layer refuses the launch with `config_untrusted`.
    TrustedNodeOverBundle {
        config_path: String,
    },
}

pub struct ConfigResolveHandler;

impl RuntimeHandler for ConfigResolveHandler {
    fn key(&self) -> &'static str {
        KEY
    }

    fn phase(&self) -> crate::runtime::HandlerPhase {
        crate::runtime::HandlerPhase::ResolveContext
    }

    fn cardinality(&self) -> crate::runtime::HandlerCardinality {
        // Each chain element resolves its own config; chain[0] sets
        // `resolved_config`, chain[1..] inject execution overrides.
        crate::runtime::HandlerCardinality::All
    }

    #[tracing::instrument(
        name = "engine:config_resolve",
        skip(self, block, ctx),
        fields(
            item_ref = %ctx.chain[ctx.current_index].resolved_ref,
            chain_index = ctx.current_index,
        )
    )]
    fn apply(&self, block: &Value, ctx: &mut CompileContext<'_>) -> Result<(), EngineError> {
        let intermediate = &ctx.chain[ctx.current_index];
        let spec: ConfigResolveSpec = serde_json::from_value(block.clone()).map_err(|e| {
            EngineError::InvalidRuntimeConfig {
                path: intermediate.source_path.display().to_string(),
                reason: format!("invalid config_resolve: {e}"),
            }
        })?;

        // Resolve each declared spec into a JSON Value. A list-form
        // returns `{path: resolved}`; a single-form returns the
        // resolved config directly. Matches Python lines 1138-1146.
        let resolved: Value = match &spec {
            ConfigResolveSpec::StrictSignedProjectBundle {
                bundle_name,
                config_path,
            } => {
                if ctx.current_index != 0 {
                    return Err(EngineError::InvalidRuntimeConfig {
                        path: intermediate.source_path.display().to_string(),
                        reason: "strict signed project-bundle Config must belong to the root Tool"
                            .into(),
                    });
                }
                let (project_root, project_content) = ctx.project_authority.ok_or_else(|| {
                    EngineError::InvalidRuntimeConfig {
                        path: config_path.clone(),
                        reason: "strict signed project-bundle Config requires admitted project-content authority".into(),
                    }
                })?;
                let mut registered_roots = ctx.roots.ordered.iter().filter(|root| {
                    matches!(
                        &root.identity,
                        crate::contracts::ItemSourceRoot::Bundle { name } if name == bundle_name
                    )
                });
                let registered_root = registered_roots
                    .next()
                    .and_then(|root| root.content_root.as_deref())
                    .ok_or_else(|| EngineError::InvalidRuntimeConfig {
                        path: config_path.clone(),
                        reason: format!(
                            "source bundle `{bundle_name}` has no registered content root"
                        ),
                    })?;
                if registered_roots.next().is_some() {
                    return Err(EngineError::InvalidRuntimeConfig {
                        path: config_path.clone(),
                        reason: format!(
                            "source bundle `{bundle_name}` has ambiguous registered roots"
                        ),
                    });
                }
                let verified = crate::config_loading::load_strict_signed_project_bundle_config(
                    project_root,
                    project_content,
                    ctx.node_trust_store,
                    registered_root,
                    bundle_name,
                    config_path,
                )?;
                serde_json::json!({
                    "value": verified.value,
                    "source": {
                        "bundle_name": bundle_name,
                        "config_path": config_path,
                        "signer_fingerprint": verified.signer_fingerprint,
                    }
                })
            }
            ConfigResolveSpec::TrustedNodeOverBundle { config_path } => {
                if ctx.current_index != 0 {
                    return Err(EngineError::InvalidRuntimeConfig {
                        path: intermediate.source_path.display().to_string(),
                        reason: "trusted node-over-bundle Config must belong to the root Tool"
                            .into(),
                    });
                }
                let load_ctx = ConfigLoadContext {
                    roots: ctx.roots,
                    parsers: ctx.parsers,
                    kinds: ctx.kinds,
                    trust_store: ctx.node_trust_store,
                    project_authority: None,
                };
                crate::config_loading::load_trusted_node_over_bundle_layers(config_path, &load_ctx)
                    .map_err(|failed| EngineError::ConfigUntrusted {
                        path: failed.path.display().to_string(),
                        reason: failed.error.to_string(),
                    })?
                    .ok_or_else(|| EngineError::InvalidRuntimeConfig {
                        path: config_path.clone(),
                        reason: "no installed bundle or node root holds this Config".into(),
                    })?
            }
            ConfigResolveSpec::Multi { specs } => {
                let mut map = Map::new();
                for s in specs {
                    let r = resolve_single(s, ctx)?;
                    map.insert(s.path.clone(), r);
                }
                Value::Object(map)
            }
            ConfigResolveSpec::Single { spec: s } => resolve_single(s, ctx)?,
        };

        // Driver wiring (Python primitive_executor.py:257-285).
        if ctx.current_index == 0 {
            // Root tool: hand the resolved config straight to the
            // tool body via parameters["resolved_config"].
            tracing::info!(
                item_ref = %ctx.chain[0].resolved_ref,
                config_resolve_mode = ?spec,
                "resolved config attached to root parameters"
            );
            insert_param(&mut ctx.params, "resolved_config", resolved);
        } else {
            // Runtime / primitive element: extract execution overrides
            // and conditionally inject into params.
            //
            // Execution config is keyed by the actual root item being
            // executed, not by the root item's selected runtime. For example
            // `tool:snap-track/scrapers/hydrate-shows` may execute through
            // `tool:snap-track/runtimes/python-function`, but the config key
            // is `tools."snap-track/scrapers/hydrate-shows"`.
            let root_ref = CanonicalRef::parse(&ctx.chain[0].resolved_ref).map_err(|e| {
                EngineError::InvalidRuntimeConfig {
                    path: ctx.chain[0].source_path.display().to_string(),
                    reason: format!(
                        "invalid root item ref `{}` in executor chain: {e}",
                        ctx.chain[0].resolved_ref
                    ),
                }
            })?;
            let load_ctx = ConfigLoadContext {
                roots: ctx.roots,
                parsers: ctx.parsers,
                kinds: ctx.kinds,
                trust_store: ctx.trust_store,
                project_authority: ctx.project_authority,
            };
            let direct_policy =
                ExecutionPolicyResolver::new(load_ctx).resolve_for_item(&root_ref)?;
            let policy = if direct_policy.loaded_layers.is_empty() {
                if value_has_execution_policy_shape(&resolved) {
                    ExecutionPolicyResolver::resolve_from_value_for_item(
                        &resolved, &root_ref, None, None,
                    )?
                } else {
                    direct_policy
                }
            } else {
                direct_policy
            };

            // Allowed keys = universal ∪ this element's
            // `execution_params`. Shape is type-validated by
            // `ExecutionParamsHandler` in the `ValidateInput`
            // phase before this handler runs, so the shared
            // `parse_execution_params` helper here will only fail
            // on a genuine engine bug (e.g. handler ordering
            // regression).
            let mut allowed: BTreeSet<String> = UNIVERSAL_EXEC_KEYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            if let Some(raw) = intermediate.parsed.get("execution_params") {
                let list = crate::runtime::handlers::execution_params::parse_execution_params(
                    raw,
                    &intermediate.source_path,
                )?;
                for s in list {
                    allowed.insert(s);
                }
            }

            let mut injected_keys: Vec<String> = Vec::new();
            let mut caller_won_keys: Vec<String> = Vec::new();
            let mut injected_sources: Vec<String> = Vec::new();
            for ek in &allowed {
                let Some(ev) = policy.get_runtime_param(ek) else {
                    continue;
                };
                if param_already_present(&ctx.params, ek) {
                    caller_won_keys.push(ek.clone());
                    continue;
                }
                injected_keys.push(ek.clone());
                if let Some(source) = policy.source_for(ek) {
                    injected_sources.push(format!("{ek}:{}", source.describe()));
                }
                insert_param(&mut ctx.params, ek, ev);
            }
            tracing::info!(
                root_item_ref = %ctx.chain[0].resolved_ref,
                runtime_item_ref = %intermediate.resolved_ref,
                lookup_key = %format!("{}s.{}", root_ref.kind, root_ref.bare_id),
                defaults_present = policy.timeout.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlDefault)
                    || policy.max_steps.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlDefault)
                    || policy.max_concurrency.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlDefault)
                    || policy.cancellation_mode.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlDefault)
                    || policy.cancellation_grace_secs.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlDefault),
                item_override_present = policy.timeout.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlItemOverride)
                    || policy.max_steps.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlItemOverride)
                    || policy.max_concurrency.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlItemOverride)
                    || policy.cancellation_mode.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlItemOverride)
                    || policy.cancellation_grace_secs.as_ref().is_some_and(|v| v.source.kind == PolicySourceKind::ExecutionYamlItemOverride),
                injected_keys = ?injected_keys,
                injected_sources = ?injected_sources,
                caller_won_keys = ?caller_won_keys,
                "execution config resolved for runtime hop"
            );
        }

        Ok(())
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────

fn insert_param(params: &mut Value, key: &str, value: Value) {
    if !params.is_object() {
        *params = Value::Object(Map::new());
    }
    if let Some(map) = params.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
}

fn param_already_present(params: &Value, key: &str) -> bool {
    params
        .as_object()
        .map(|m| m.contains_key(key))
        .unwrap_or(false)
}

fn resolve_single(spec: &ConfigSpec, ctx: &CompileContext<'_>) -> Result<Value, EngineError> {
    let load_ctx = ConfigLoadContext {
        roots: ctx.roots,
        parsers: ctx.parsers,
        kinds: ctx.kinds,
        trust_store: ctx.trust_store,
        project_authority: ctx.project_authority,
    };
    Ok(resolve_config_spec(spec, &load_ctx)?.value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::LogicalProject;

    use crate::config_loading::deep_merge;
    use crate::item_resolution::{ResolutionRoot, ResolutionRoots};
    use crate::kind_registry::KindRegistry;
    use crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors;
    use crate::runtime::{ChainIntermediate, HostEnvBindings, SpecOverrides, TemplateContext};
    use crate::trust::TrustStore;
    use lillux::crypto::Ed25519SigningKey;
    use serde_json::json;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;

    const STRICT_PATH: &str =
        "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml";

    fn test_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[42u8; 32])
    }

    fn test_trust_store() -> TrustStore {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        TrustStore::from_signers(vec![crate::trust::TrustedSigner {
            fingerprint: crate::trust::compute_fingerprint(&vk),
            verifying_key: vk,
            label: None,
        }])
    }

    fn tempdir(label: &str) -> PathBuf {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        let dir = std::env::temp_dir().join(format!(
            "rye_cfgres_{}_{}_{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sign_yaml(yaml: &str) -> String {
        lillux::signature::sign_content(yaml, &test_signing_key(), "#", None)
    }

    /// Write a `config` kind schema to `kinds_dir/config/config.kind-schema.yaml`.
    fn write_config_kind_schema(kinds_dir: &std::path::Path) {
        let yaml = "\
location:
  directory: config
resolution: []
effective_trust:
  include_references: false
formats:
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
metadata:
  rules: {}
";
        let dir = kinds_dir.join("config");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.kind-schema.yaml"), sign_yaml(yaml)).unwrap();
    }

    /// Create `<ai_root>/config/<rel_path>` containing signed YAML.
    fn write_signed_config(ai_root: &std::path::Path, rel_path: &str, body: &str) -> PathBuf {
        let p = ai_root.join("config").join(rel_path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, sign_yaml(body)).unwrap();
        p
    }

    /// Build a (kinds, parsers, trust, roots) test rig with project and
    /// bundle roots at unique tempdirs.
    struct TestRig {
        kinds: KindRegistry,
        parsers: crate::parsers::dispatcher::ParserDispatcher,
        trust: TrustStore,
        roots: ResolutionRoots,
        system_ai: PathBuf,
        project_ai: PathBuf,
    }

    fn build_rig() -> TestRig {
        let trust = test_trust_store();

        // System .ryeos/ also hosts the kind schemas the registry loader scans.
        let system_root = tempdir("sys");
        let project_root = tempdir("proj");
        let system_ai = system_root.join(".ryeos");
        let project_ai = project_root.join(".ryeos");
        fs::create_dir_all(&system_ai).unwrap();
        fs::create_dir_all(&project_ai).unwrap();

        // Kind schema lives only in the system tier (loader scans
        // `<root>/node/engine/kinds`).
        let kinds_dir = system_ai.join("node").join("engine").join("kinds");
        fs::create_dir_all(&kinds_dir).unwrap();
        write_config_kind_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(std::slice::from_ref(&kinds_dir), &trust).unwrap();
        assert!(kinds.contains("config"), "config kind must be registered");

        let parsers = dispatcher_with_canonical_bundle_descriptors();

        let roots = ResolutionRoots {
            logical_project: LogicalProject::Absent(
                crate::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            owned_namespaces: Vec::new(),
            ordered: vec![
                ResolutionRoot {
                    space: crate::contracts::ItemSpace::Project,
                    identity: crate::contracts::ItemSourceRoot::Project,
                    label: "project".into(),
                    ai_root: project_ai.clone(),
                    content_root: Some(project_root.clone()),
                },
                ResolutionRoot {
                    space: crate::contracts::ItemSpace::Bundle,
                    identity: crate::contracts::ItemSourceRoot::Bundle {
                        name: "system".to_owned(),
                    },
                    label: "system(node)".into(),
                    ai_root: system_ai.clone(),
                    content_root: Some(system_root.clone()),
                },
            ],
        };

        TestRig {
            kinds,
            parsers,
            trust,
            roots,
            system_ai,
            project_ai,
        }
    }

    /// Helper to build a CompileContext over a synthetic chain.
    static NULL_PARAMS: Value = Value::Null;
    static EMPTY_HOST_ENV: std::sync::LazyLock<HostEnvBindings> =
        std::sync::LazyLock::new(HostEnvBindings::default);

    fn run_handler(
        rig: &TestRig,
        chain: Vec<ChainIntermediate>,
        current_index: usize,
        block: Value,
        initial_params: Value,
    ) -> Result<Value, EngineError> {
        let mut ctx = CompileContext {
            template_ctx: TemplateContext::new(PathBuf::from("/dev/null")),
            env: HashMap::new(),
            env_sources: HashMap::new(),
            spec_overrides: SpecOverrides::default(),
            params: initial_params,
            original_params: &NULL_PARAMS,
            chain: &chain,
            current_index,
            roots: &rig.roots,
            parsers: &rig.parsers,
            kinds: &rig.kinds,
            trust_store: &rig.trust,
            node_trust_store: &rig.trust,
            project_root: None,
            project_authority: None,
            sealed_content: None,
            root_trust_class: crate::resolution::TrustClass::TrustedBundle,
            host_env: &EMPTY_HOST_ENV,
        };
        ConfigResolveHandler.apply(&block, &mut ctx)?;
        Ok(ctx.params)
    }

    #[test]
    fn strict_project_bundle_requires_admitted_content_and_overwrites_caller_projection() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        let declaration = json!({
            "type": "strict_signed_project_bundle",
            "bundle_name": "bundle-release",
            "config_path": STRICT_PATH,
        });
        let chain = vec![fake_intermediate("@subprocess", json!({}))];
        let denied = run_handler(
            &rig,
            chain.clone(),
            0,
            declaration.clone(),
            json!({"resolved_config":{"forged":true}}),
        )
        .unwrap_err()
        .to_string();
        assert!(denied.contains("admitted project-content authority"));

        let project_root = rig.project_ai.parent().unwrap();
        let registered = tempfile::tempdir().unwrap();
        let manifest =
            "name: bundle-release\nversion: 0.1.0\nprovides_kinds: []\nrequires_kinds: []\n";
        let registered_manifest = registered.path().join(".ryeos/manifest.yaml");
        fs::create_dir_all(registered_manifest.parent().unwrap()).unwrap();
        fs::write(&registered_manifest, sign_yaml(manifest)).unwrap();
        let source_manifest = project_root.join("bundles/bundle-release/.ryeos/manifest.yaml");
        fs::create_dir_all(source_manifest.parent().unwrap()).unwrap();
        fs::write(&source_manifest, sign_yaml(manifest)).unwrap();
        let config = project_root.join(STRICT_PATH);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, sign_yaml("purpose: authentic\n")).unwrap();
        let pinned = lillux::PinnedDirectory::open(project_root)
            .unwrap()
            .unwrap();
        let mut roots = rig.roots.clone();
        roots.ordered.push(ResolutionRoot {
            space: crate::contracts::ItemSpace::Bundle,
            identity: crate::contracts::ItemSourceRoot::Bundle {
                name: "bundle-release".to_owned(),
            },
            label: "bundle:bundle-release".to_owned(),
            ai_root: registered.path().join(".ryeos"),
            content_root: Some(registered.path().to_path_buf()),
        });
        let original = json!({"resolved_config":{"forged":true}, "release_input":{}});
        let mut ctx = CompileContext {
            template_ctx: TemplateContext::new(PathBuf::from("/dev/null")),
            env: HashMap::new(),
            env_sources: HashMap::new(),
            spec_overrides: SpecOverrides::default(),
            params: original.clone(),
            original_params: &original,
            chain: &chain,
            current_index: 0,
            roots: &roots,
            parsers: &rig.parsers,
            kinds: &rig.kinds,
            trust_store: &rig.trust,
            node_trust_store: &rig.trust,
            project_root: Some(project_root),
            project_authority: Some((project_root, &pinned)),
            sealed_content: None,
            root_trust_class: crate::resolution::TrustClass::TrustedBundle,
            host_env: &EMPTY_HOST_ENV,
        };
        ConfigResolveHandler.apply(&declaration, &mut ctx).unwrap();
        let projected = crate::runtime::subprocess_invocation_params(&original, &ctx.params);
        assert_eq!(
            projected["resolved_config"]["value"]["purpose"],
            "authentic"
        );
        assert_eq!(
            projected["resolved_config"]["source"]["bundle_name"],
            "bundle-release"
        );
        assert_eq!(
            projected["resolved_config"]["source"]["config_path"],
            STRICT_PATH
        );
        assert!(projected["resolved_config"].get("forged").is_none());
    }

    fn fake_intermediate(executor_id: &str, parsed: Value) -> ChainIntermediate {
        ChainIntermediate {
            executor_id: executor_id.into(),
            resolved_ref: format!("tool:{executor_id}"),
            kind: "tool".into(),
            source_path: PathBuf::from("/tmp/fake"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed,
        }
    }

    fn fake_intermediate_with_ref(
        executor_id: &str,
        resolved_ref: &str,
        parsed: Value,
    ) -> ChainIntermediate {
        ChainIntermediate {
            executor_id: executor_id.into(),
            resolved_ref: resolved_ref.into(),
            kind: "tool".into(),
            source_path: PathBuf::from("/tmp/fake"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed,
        }
    }

    // ── Tests ────────────────────────────────────────────────────────

    #[test]
    fn deep_merge_recursive_dicts() {
        let base = json!({ "a": { "x": 1, "y": 2 }, "b": 1 });
        let over = json!({ "a": { "y": 99, "z": 3 }, "c": 4 });
        let out = deep_merge(base, over);
        assert_eq!(
            out,
            json!({ "a": { "x": 1, "y": 99, "z": 3 }, "b": 1, "c": 4 })
        );
    }

    #[test]
    fn deep_merge_excludes_extends_key() {
        let base = json!({ "x": 1 });
        let over = json!({ "x": 2, "extends": "should_drop" });
        let out = deep_merge(base, over);
        assert_eq!(out, json!({ "x": 2 }));
    }

    #[test]
    fn deep_merge_override_replaces_lists() {
        let base = json!({ "xs": [1, 2, 3] });
        let over = json!({ "xs": [4] });
        let out = deep_merge(base, over);
        assert_eq!(out, json!({ "xs": [4] }));
    }

    // ── Integration: deep_merge across two layers ────────────────────

    #[test]
    fn single_spec_deep_merge_project_overrides_system() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(
            &rig.system_ai,
            "execution/execution.yaml",
            "defaults:\n  timeout: 10\n  max_steps: 5\nshared: from_system\n",
        );
        write_signed_config(
            &rig.project_ai,
            "execution/execution.yaml",
            "defaults:\n  timeout: 99\nproject_only: yes\n",
        );

        let chain = vec![fake_intermediate("git", json!({}))];
        let block = json!({ "type": "single", "spec": { "path": "execution/execution.yaml" } });

        let params = run_handler(&rig, chain, 0, block, json!({})).unwrap();
        let resolved = params.get("resolved_config").unwrap();

        // defaults.timeout overridden by project (99), max_steps from
        // system survives, shared kept from system, project_only
        // added.
        assert_eq!(resolved["defaults"]["timeout"], json!(99));
        assert_eq!(resolved["defaults"]["max_steps"], json!(5));
        assert_eq!(resolved["shared"], json!("from_system"));
        assert_eq!(resolved["project_only"], json!("yes"));
    }

    #[test]
    fn first_match_returns_project_version() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(&rig.system_ai, "alpha.yaml", "winner: system\n");
        write_signed_config(&rig.project_ai, "alpha.yaml", "winner: project\n");

        let chain = vec![fake_intermediate("git", json!({}))];
        let block =
            json!({ "type": "single", "spec": { "path": "alpha.yaml", "mode": "first_match" } });

        let params = run_handler(&rig, chain, 0, block, json!({})).unwrap();
        assert_eq!(
            params["resolved_config"]["winner"],
            json!("project"),
            "first_match must walk project → system"
        );
    }

    #[test]
    fn tampered_config_file_returns_content_hash_mismatch() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        let path = write_signed_config(&rig.project_ai, "tamper.yaml", "defaults:\n  timeout: 1\n");
        // Tamper: append after signing so content_hash no longer
        // matches what's in the signature header.
        let mut tampered = fs::read_to_string(&path).unwrap();
        tampered.push_str("evil: true\n");
        fs::write(&path, tampered).unwrap();

        let chain = vec![fake_intermediate("git", json!({}))];
        let block = json!({ "type": "single", "spec": { "path": "tamper.yaml" } });

        let err = run_handler(&rig, chain, 0, block, json!({})).unwrap_err();
        assert!(
            matches!(err, EngineError::ContentHashMismatch { .. }),
            "expected ContentHashMismatch, got {err:?}"
        );
    }

    #[test]
    fn multi_spec_returns_path_keyed_map() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(&rig.project_ai, "a.yaml", "from: a\n");
        write_signed_config(&rig.project_ai, "sub/b.yaml", "from: b\n");

        let chain = vec![fake_intermediate("git", json!({}))];
        let block = json!({ "type": "multi", "specs": [
            { "path": "a.yaml" },
            { "path": "sub/b.yaml", "mode": "first_match" },
        ] });

        let params = run_handler(&rig, chain, 0, block, json!({})).unwrap();
        let resolved = params.get("resolved_config").unwrap();
        assert_eq!(resolved["a.yaml"]["from"], json!("a"));
        assert_eq!(resolved["sub/b.yaml"]["from"], json!("b"));
    }

    #[test]
    fn chain_root_index_zero_writes_resolved_config_param() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(&rig.project_ai, "x.yaml", "k: v\n");

        let chain = vec![fake_intermediate("mytool", json!({}))];
        let block = json!({ "type": "single", "spec": { "path": "x.yaml" } });
        let params = run_handler(&rig, chain, 0, block, json!({})).unwrap();
        assert!(params.get("resolved_config").is_some());
        assert_eq!(params["resolved_config"]["k"], json!("v"));
    }

    #[test]
    fn chain_non_root_filters_to_execution_params_plus_universal_timeout() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        // Config has timeout (universal), max_steps (declared),
        // and max_concurrency (known policy field, but not in
        // execution_params and not universal for this runtime hop).
        // Plus a per-tool override that bumps timeout for `mytool`.
        write_signed_config(
            &rig.project_ai,
            "exec.yaml",
            "defaults:\n  timeout: 30\n  max_steps: 5\n  max_concurrency: 2\n\
             items:\n  tool:\n    mytool:\n      timeout: 60\n",
        );

        // chain[0] = the root tool; chain[1] = a runtime element
        // whose `execution_params` declares only `max_steps`.
        let chain = vec![
            fake_intermediate("mytool", json!({})),
            fake_intermediate(
                "ryeos/core/subprocess/execute",
                json!({
                    "execution_params": ["max_steps"],
                    "config_resolve": { "path": "exec.yaml" },
                }),
            ),
        ];
        let block = json!({ "type": "single", "spec": { "path": "exec.yaml" } });

        let params = run_handler(&rig, chain, 1, block, json!({})).unwrap();
        // Per-tool override wins for timeout.
        assert_eq!(params["timeout"], json!(60));
        // Declared execution_param surfaces.
        assert_eq!(params["max_steps"], json!(5));
        // Known but non-allowed execution-policy field MUST NOT leak in.
        assert!(
            params.get("max_concurrency").is_none(),
            "max_concurrency bled through filter: {params:?}"
        );
        // Root-tool sentinel must NOT appear on a non-root call.
        assert!(params.get("resolved_config").is_none());
    }

    #[test]
    fn chain_non_root_tool_override_uses_root_item_id_not_runtime_id() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(
            &rig.project_ai,
            "exec.yaml",
            "defaults:\n  timeout: 300\n\
             items:\n  tool:\n    my/app/tool:\n      timeout: 7200\n    my/runtimes/python-function:\n      timeout: 111\n",
        );

        let chain = vec![
            // Root item is `tool:my/app/tool`, but it executes via the shared
            // Python runtime. The per-tool override must match the root item,
            // not the runtime id.
            fake_intermediate_with_ref(
                "tool:my/runtimes/python-function",
                "tool:my/app/tool",
                json!({}),
            ),
            fake_intermediate_with_ref(
                "tool:my/runtimes/python-function",
                "tool:my/runtimes/python-function",
                json!({ "config_resolve": { "path": "exec.yaml" } }),
            ),
        ];
        let block = json!({ "type": "single", "spec": { "path": "exec.yaml" } });

        let params = run_handler(&rig, chain, 1, block, json!({})).unwrap();
        assert_eq!(params["timeout"], json!(7200));
    }

    #[test]
    fn chain_non_root_injects_cancellation_policy_for_native_async() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(
            &rig.project_ai,
            "exec.yaml",
            "defaults:\n  cancellation_mode: graceful\n  cancellation_grace_secs: 5\n\
             items:\n  tool:\n    my/app/tool:\n      cancellation_grace_secs: 90\n",
        );

        let chain = vec![
            fake_intermediate_with_ref("tool:my/runtimes/native", "tool:my/app/tool", json!({})),
            fake_intermediate_with_ref(
                "tool:my/runtimes/native",
                "tool:my/runtimes/native",
                json!({ "config_resolve": { "path": "exec.yaml" } }),
            ),
        ];
        let block = json!({ "type": "single", "spec": { "path": "exec.yaml" } });

        let params = run_handler(&rig, chain, 1, block, json!({})).unwrap();
        assert_eq!(params["cancellation_mode"], json!("graceful"));
        assert_eq!(params["cancellation_grace_secs"], json!(90));
    }

    #[test]
    fn chain_non_root_does_not_overwrite_caller_provided_params() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        write_signed_config(
            &rig.project_ai,
            "exec.yaml",
            "defaults:\n  timeout: 30\n  max_steps: 5\n",
        );

        let chain = vec![
            fake_intermediate("mytool", json!({})),
            fake_intermediate(
                "ryeos/core/subprocess/execute",
                json!({ "execution_params": ["max_steps"] }),
            ),
        ];
        let block = json!({ "type": "single", "spec": { "path": "exec.yaml" } });

        // Caller already specified timeout=7 and max_steps=2 — these
        // must win over the resolved config (Python's `if not in
        // parameters` guard).
        let initial = json!({ "timeout": 7, "max_steps": 2 });
        let params = run_handler(&rig, chain, 1, block, initial).unwrap();
        assert_eq!(params["timeout"], json!(7));
        assert_eq!(params["max_steps"], json!(2));
    }

    #[test]
    fn unsigned_config_warns_but_does_not_fail() {
        crate::skip_without_live_bundles!();
        let rig = build_rig();
        // Write file WITHOUT a signature header.
        let path = rig.project_ai.join("config").join("plain.yaml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "k: v\n").unwrap();

        let chain = vec![fake_intermediate("git", json!({}))];
        let block = json!({ "type": "single", "spec": { "path": "plain.yaml" } });

        let params = run_handler(&rig, chain, 0, block, json!({})).unwrap();
        assert_eq!(params["resolved_config"]["k"], json!("v"));
    }

    // ── trusted_node_over_bundle ─────────────────────────────────────────

    /// The rig plus a node root at its own directory, holding the node's own
    /// config. Returns the rig and the node `.ryeos` path.
    fn rig_with_node_root() -> (TestRig, PathBuf) {
        let mut rig = build_rig();
        let node_root = tempdir("node");
        let node_ai = node_root.join(".ryeos");
        fs::create_dir_all(&node_ai).unwrap();
        // Highest priority first, as `launch_config_roots` orders them: the
        // node's own root sits ahead of the installed bundles.
        let at = rig
            .roots
            .ordered
            .iter()
            .position(|root| root.space == crate::contracts::ItemSpace::Bundle)
            .unwrap();
        rig.roots.ordered.insert(
            at,
            ResolutionRoot {
                space: crate::contracts::ItemSpace::Node,
                identity: crate::contracts::ItemSourceRoot::Node,
                label: "node".into(),
                ai_root: node_ai.clone(),
                content_root: Some(node_root),
            },
        );
        (rig, node_ai)
    }

    fn trusted_block() -> Value {
        json!({ "type": "trusted_node_over_bundle", "config_path": "web/fetch.yaml" })
    }

    fn run_trusted(rig: &TestRig) -> Result<Value, EngineError> {
        let chain = vec![fake_intermediate("fetch", json!({}))];
        run_handler(rig, chain, 0, trusted_block(), json!({}))
    }

    #[test]
    fn trusted_node_over_bundle_gives_the_bundle_default_when_no_node_file_exists() {
        crate::skip_without_live_bundles!();
        let (rig, _node) = rig_with_node_root();
        write_signed_config(
            &rig.system_ai,
            "web/fetch.yaml",
            "allow_private_networks: false\n",
        );
        let params = run_trusted(&rig).unwrap();
        assert_eq!(
            params["resolved_config"]["allow_private_networks"],
            json!(false)
        );
    }

    #[test]
    fn trusted_node_over_bundle_takes_a_trusted_node_override() {
        crate::skip_without_live_bundles!();
        let (rig, node) = rig_with_node_root();
        write_signed_config(
            &rig.system_ai,
            "web/fetch.yaml",
            "allow_private_networks: false\n",
        );
        write_signed_config(&node, "web/fetch.yaml", "allow_private_networks: true\n");
        let params = run_trusted(&rig).unwrap();
        assert_eq!(
            params["resolved_config"]["allow_private_networks"],
            json!(true)
        );
    }

    #[test]
    fn trusted_node_over_bundle_never_reads_a_project_file() {
        crate::skip_without_live_bundles!();
        let (rig, _node) = rig_with_node_root();
        write_signed_config(
            &rig.system_ai,
            "web/fetch.yaml",
            "allow_private_networks: false\n",
        );
        write_signed_config(
            &rig.project_ai,
            "web/fetch.yaml",
            "allow_private_networks: true\n",
        );
        let params = run_trusted(&rig).unwrap();
        assert_eq!(
            params["resolved_config"]["allow_private_networks"],
            json!(false)
        );
        let unsigned = rig.project_ai.join("config/web/fetch.yaml");
        fs::write(&unsigned, "allow_private_networks: true\n").unwrap();
        let params = run_trusted(&rig).unwrap();
        assert_eq!(
            params["resolved_config"]["allow_private_networks"],
            json!(false)
        );
    }

    #[test]
    fn trusted_node_over_bundle_refuses_an_unsigned_node_file_and_names_it() {
        crate::skip_without_live_bundles!();
        let (rig, node) = rig_with_node_root();
        write_signed_config(
            &rig.system_ai,
            "web/fetch.yaml",
            "allow_private_networks: false\n",
        );
        let file = node.join("config/web/fetch.yaml");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "allow_private_networks: true\n").unwrap();
        let err = run_trusted(&rig).unwrap_err();
        match err {
            EngineError::ConfigUntrusted { path, .. } => {
                assert!(path.ends_with("config/web/fetch.yaml"), "{path}");
                assert!(path.contains(".ryeos"), "{path}");
            }
            other => panic!("expected ConfigUntrusted, got {other:?}"),
        }
    }

    #[test]
    fn trusted_node_over_bundle_refuses_a_tampered_node_file() {
        crate::skip_without_live_bundles!();
        let (rig, node) = rig_with_node_root();
        write_signed_config(
            &rig.system_ai,
            "web/fetch.yaml",
            "allow_private_networks: false\n",
        );
        let file = write_signed_config(&node, "web/fetch.yaml", "allow_private_networks: false\n");
        let mut text = fs::read_to_string(&file).unwrap();
        text.push_str("allow_private_networks: true\n");
        fs::write(&file, text).unwrap();
        assert!(matches!(
            run_trusted(&rig).unwrap_err(),
            EngineError::ConfigUntrusted { .. }
        ));
    }

    #[test]
    fn trusted_node_over_bundle_with_no_layer_anywhere_is_refused_not_defaulted() {
        crate::skip_without_live_bundles!();
        let (rig, _node) = rig_with_node_root();
        assert!(matches!(
            run_trusted(&rig).unwrap_err(),
            EngineError::InvalidRuntimeConfig { .. }
        ));
    }

    #[test]
    fn trusted_node_over_bundle_refuses_unknown_fields_and_a_non_root_element() {
        crate::skip_without_live_bundles!();
        let (rig, _node) = rig_with_node_root();
        let chain = vec![fake_intermediate("fetch", json!({}))];
        let block = json!({
            "type": "trusted_node_over_bundle", "config_path": "web/fetch.yaml", "extra": 1
        });
        assert!(matches!(
            run_handler(&rig, chain, 0, block, json!({})).unwrap_err(),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        let chain = vec![
            fake_intermediate("fetch", json!({})),
            fake_intermediate("runtime", json!({})),
        ];
        assert!(matches!(
            run_handler(&rig, chain, 1, trusted_block(), json!({})).unwrap_err(),
            EngineError::InvalidRuntimeConfig { .. }
        ));
    }
}
