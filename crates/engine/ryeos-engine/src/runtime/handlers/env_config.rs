//! `EnvConfigHandler` — claims the top-level `env_config` block.
//!
//! Owns local interpreter resolution and symbolic realization-member selection,
//! and merges declared env entries into the compile context. Sets
//! `template_ctx.interpreter` so downstream templates like `${interpreter}` resolve.
//! The daemon owns admission/materialization of realization commands; selecting
//! one here does not prove its availability or grant access to its bytes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::contracts::RuntimeEnvSource;
use crate::error::EngineError;
use crate::runtime::{
    CompileContext, HostEnvBindings, RuntimeHandler, expand_env_value, is_reserved_env_name,
};

pub const KEY: &str = "env_config";

/// Per-platform path separator. The bundle YAMLs target Unix-style
/// hosts; matches Python `os.pathsep`.
const PATH_SEP: &str = ":";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvConfig {
    #[serde(default)]
    pub interpreter: Option<InterpreterConfig>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// PATH-style env-var mutations:
    /// `{VAR_NAME: {prepend: [...], append: [...]}}`. Templated
    /// values are deduplicated against existing entries (current
    /// `ctx.env[var]`, falling back to the host env).
    #[serde(default)]
    pub env_paths: HashMap<String, EnvPathMutation>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvPathMutation {
    #[serde(default)]
    pub prepend: Vec<String>,
    #[serde(default)]
    pub append: Vec<String>,
}

/// Local resolution and explicit selection from the execution's own admitted
/// external realizations share the ordinary runtime command/argument pipeline.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InterpreterConfig {
    LocalBinary {
        binary: String,
        #[serde(default)]
        candidates: Vec<String>,
        #[serde(default)]
        search_paths: Vec<String>,
        var: Option<String>,
        /// Bare names tried at the end and resolved against the engine
        /// process's PATH before the isolation boundary.
        #[serde(default)]
        path_candidates: Vec<String>,
    },
    /// Select one direct executable without inspecting host paths/environment.
    /// Its loader/library closure must still be qualified, and its exact member
    /// is admitted by the existing daemon realization-command owner.
    RealizationMember {
        realization_id: String,
        relative_path: String,
    },
    /// A runtime interpreter with two arms. Which one a launch runs is chosen
    /// only from that launch's standing realization record for the slot, never
    /// from the request, the environment, the project or a grant.
    Slot {
        /// A slot of the same runtime's authored `external_product_slots`.
        slot_id: String,
        /// Run when the standing record pins the slot.
        pinned: SlotPinnedArm,
        /// Run when the standing record leaves the slot to the host.
        host: SlotHostConfig,
    },
}

/// The pinned arm of a [`InterpreterConfig::Slot`]: exactly a
/// `realization_member` interpreter, and its realization is the slot's own.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlotPinnedArm {
    RealizationMember {
        realization_id: String,
        relative_path: String,
    },
}

/// The host arm of a [`InterpreterConfig::Slot`]: exactly a `local_binary`
/// interpreter.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlotHostConfig {
    LocalBinary {
        binary: String,
        #[serde(default)]
        candidates: Vec<String>,
        #[serde(default)]
        search_paths: Vec<String>,
        var: Option<String>,
        #[serde(default)]
        path_candidates: Vec<String>,
    },
}

impl SlotPinnedArm {
    fn as_interpreter(&self) -> InterpreterConfig {
        let Self::RealizationMember {
            realization_id,
            relative_path,
        } = self;
        InterpreterConfig::RealizationMember {
            realization_id: realization_id.clone(),
            relative_path: relative_path.clone(),
        }
    }
}

impl SlotHostConfig {
    fn as_interpreter(&self) -> InterpreterConfig {
        let Self::LocalBinary {
            binary,
            candidates,
            search_paths,
            var,
            path_candidates,
        } = self;
        InterpreterConfig::LocalBinary {
            binary: binary.clone(),
            candidates: candidates.clone(),
            search_paths: search_paths.clone(),
            var: var.clone(),
            path_candidates: path_candidates.clone(),
        }
    }
}

pub fn resolve_interpreter(
    config: &InterpreterConfig,
    project_root: Option<&Path>,
) -> Result<String, EngineError> {
    resolve_interpreter_with_env(config, project_root, |name| std::env::var(name).ok())
}

fn resolve_interpreter_with_env(
    config: &InterpreterConfig,
    project_root: Option<&Path>,
    mut read_env: impl FnMut(&str) -> Option<String>,
) -> Result<String, EngineError> {
    match config {
        InterpreterConfig::Slot { .. } => Err(EngineError::InvalidRuntimeConfig {
            path: "env_config.interpreter".to_owned(),
            reason: "a slot interpreter has two arms and resolves only through its slot".to_owned(),
        }),
        InterpreterConfig::RealizationMember {
            realization_id,
            relative_path,
        } => {
            let command = format!(
                "{}{realization_id}/{relative_path}",
                crate::external_content::REALIZATION_COMMAND_PREFIX,
            );
            let invalid = |reason: String| EngineError::InvalidRuntimeConfig {
                path: "env_config.interpreter".to_owned(),
                reason,
            };
            let selected = crate::external_content::parse_realization_command_ref(&command)
                .map_err(|error| invalid(format!("{error:#}")))?
                .ok_or_else(|| {
                    invalid("interpreter must select a realization member".to_owned())
                })?;
            // Parsing the combined command also validates the canonical path.
            // Check its split against both authored fields so a slash inside
            // realization_id cannot silently become part of relative_path.
            if selected.realization_id != *realization_id
                || selected.relative_path != *relative_path
            {
                return Err(invalid(
                    "interpreter realization coordinates are not canonical".to_owned(),
                ));
            }
            Ok(command)
        }
        InterpreterConfig::LocalBinary {
            binary,
            candidates,
            search_paths,
            var,
            path_candidates,
        } => {
            // 1. Env-var override
            if let Some(v) = var
                && let Some(val) = read_env(v)
            {
                return Ok(val);
            }
            // 2. Project-local search paths × {binary, ...candidates}
            if let Some(root) = project_root {
                let binaries = std::iter::once(binary).chain(candidates.iter());
                for search_path in search_paths {
                    for b in binaries.clone() {
                        let candidate = root.join(search_path).join(b);
                        if candidate.exists() {
                            return Ok(candidate.to_string_lossy().to_string());
                        }
                    }
                }
            }
            // 3. Resolve PATH candidates now. Isolationed subprocess specs require
            // an absolute executable and cannot defer lookup to spawn time.
            for name in path_candidates {
                if let Some(path) = resolve_path_candidate(name) {
                    return Ok(path.to_string_lossy().into_owned());
                }
            }
            Err(EngineError::RuntimeBinaryNotFound {
                binary: binary.clone(),
            })
        }
    }
}

/// Search path used when the engine process has no `PATH`. A node supervised
/// by its host service starts with an empty environment by design (it never
/// inherits an administrator's or login session's `PATH`), so bare
/// `path_candidates` would otherwise never resolve there. This is a fixed
/// system location list, not inherited configuration.
const DEFAULT_SEARCH_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

fn resolve_path_candidate(name: &str) -> Option<PathBuf> {
    resolve_path_candidate_in(name, std::env::var_os("PATH"))
}

fn resolve_path_candidate_in(name: &str, path: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let candidate = Path::new(name);
    if candidate.components().count() > 1 {
        return if candidate.is_file() {
            std::fs::canonicalize(candidate).ok()
        } else {
            None
        };
    }
    let search_path = path.unwrap_or_else(|| DEFAULT_SEARCH_PATH.into());
    std::env::split_paths(&search_path)
        .map(|directory| directory.join(candidate))
        .find(|path| path.is_file())
        .and_then(|path| std::fs::canonicalize(path).ok())
}

pub struct EnvConfigHandler;

impl RuntimeHandler for EnvConfigHandler {
    fn phase(&self) -> crate::runtime::HandlerPhase {
        crate::runtime::HandlerPhase::ResolveContext
    }

    fn cardinality(&self) -> crate::runtime::HandlerCardinality {
        // env layers across the chain
        crate::runtime::HandlerCardinality::All
    }

    fn key(&self) -> &'static str {
        KEY
    }

    #[tracing::instrument(
        name = "engine:env_config",
        skip(self, block, ctx),
        fields(
            item_ref = %ctx.chain[ctx.current_index].resolved_ref,
            chain_index = ctx.current_index,
        )
    )]
    fn apply(&self, block: &Value, ctx: &mut CompileContext<'_>) -> Result<(), EngineError> {
        let intermediate = &ctx.chain[ctx.current_index];
        let env_config: EnvConfig = serde_json::from_value(block.clone()).map_err(|e| {
            EngineError::InvalidRuntimeConfig {
                path: intermediate.source_path.display().to_string(),
                reason: format!("invalid env_config: {e}"),
            }
        })?;

        // Always-present extra: this element's directory. Templates
        // may reference `${runtime_dir}` to locate sibling files
        // (e.g. PATH entries or runtime launcher args) without
        // cross-element peeking.
        // Last-write-wins across the chain, matching env_paths
        // layering.
        if let Some(parent) = intermediate.source_path.parent() {
            ctx.template_ctx.extra.insert(
                "runtime_dir".to_owned(),
                parent.to_string_lossy().into_owned(),
            );
        }

        // Chains run from the invoked item outwards. The nearest explicit
        // interpreter owns selection; later shared-runtime declarations are
        // defaults. Decode and validate every block, but never resolve a losing
        // local default (including its host env/PATH reads and var injection).
        // Other env/env_paths entries retain their normal layering below.
        if let Some(InterpreterConfig::Slot {
            slot_id,
            pinned,
            host,
        }) = env_config.interpreter.as_ref()
        {
            apply_slot_interpreter(ctx, slot_id, pinned, host)?;
        } else if let Some(ic) = env_config.interpreter.as_ref() {
            if let InterpreterConfig::LocalBinary { var: Some(v), .. } = ic
                && is_reserved_env_name(v)
                && v != "RYEOS_PYTHON"
            {
                return Err(EngineError::ReservedEnvKey { key: v.clone() });
            }
            // Realization coordinate validation is pure and must still reject
            // malformed losing declarations. Local resolution, by contrast,
            // inspects the host and belongs only to the selected declaration.
            let symbolic = if matches!(ic, InterpreterConfig::RealizationMember { .. }) {
                Some(resolve_interpreter(ic, ctx.project_root)?)
            } else {
                None
            };
            if ctx.template_ctx.interpreter.is_none() {
                let resolved = match symbolic {
                    Some(command) => command,
                    None => resolve_interpreter(ic, ctx.project_root)?,
                };
                ctx.template_ctx.interpreter = Some(resolved.clone());
                ctx.spec_overrides.interpreter_owner_index = Some(ctx.current_index);
                if let InterpreterConfig::LocalBinary { var: Some(v), .. } = ic {
                    ctx.env.insert(v.clone(), resolved);
                    ctx.env_sources
                        .insert(v.clone(), RuntimeEnvSource::RuntimeInterpreter);
                }
            }
        }

        for (k, v) in env_config.env {
            if is_reserved_env_name(&k) {
                return Err(EngineError::ReservedEnvKey { key: k });
            }
            ctx.env_sources
                .insert(k.clone(), RuntimeEnvSource::RuntimeDescriptor);
            ctx.env.insert(k, v);
        }

        // PATH-style mutations. Templated values are expanded
        // against the same `template_ctx` that `tool_dir`,
        // `runtime_dir`, `interpreter`, etc. already populated, so
        // bundle YAMLs can write entries like
        // `{prepend: ["${runtime_dir}/bin"]}` directly.
        apply_env_paths(
            &env_config.env_paths,
            &mut ctx.env,
            &mut ctx.env_sources,
            &ctx.template_ctx,
            ctx.host_env,
        )?;

        Ok(())
    }
}

/// The slot ids a chain element authored in `external_product_slots`.
fn authored_slot_ids(parsed: &Value) -> Vec<&str> {
    parsed
        .get("external_product_slots")
        .and_then(Value::as_array)
        .map(|slots| {
            slots
                .iter()
                .filter_map(|slot| slot.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

/// A non-root chain element that authors product slots must interpret them
/// through a `slot` interpreter: nothing else can choose between a pinned and
/// a host interpreter for those slots. Runs over the whole chain, so an
/// element with no `env_config` block at all is refused too.
pub fn check_runtime_slot_declarations(
    chain: &[crate::runtime::ChainIntermediate],
) -> Result<(), EngineError> {
    for element in chain.iter().skip(1) {
        let declares = element
            .parsed
            .get("external_product_slots")
            .and_then(Value::as_array)
            .is_some_and(|slots| !slots.is_empty());
        if !declares {
            continue;
        }
        let is_slot = element
            .parsed
            .get(KEY)
            .and_then(|block| block.get("interpreter"))
            .and_then(|interpreter| interpreter.get("type"))
            .and_then(Value::as_str)
            == Some("slot");
        if !is_slot {
            return Err(EngineError::DeclaredSlotWithoutSlotInterpreter {
                runtime_ref: element.resolved_ref.clone(),
            });
        }
    }
    Ok(())
}

/// Validate both arms of a slot interpreter exactly as the standalone types
/// are validated, check the slot against this element's authored slots, and,
/// when this element supplies the winning interpreter, record both resolved
/// arms. The host arm is resolved here only to be carried; whether it runs is
/// decided later from the launch's standing record.
fn apply_slot_interpreter(
    ctx: &mut CompileContext<'_>,
    slot_id: &str,
    pinned: &SlotPinnedArm,
    host: &SlotHostConfig,
) -> Result<(), EngineError> {
    let invalid = |reason: String| EngineError::InvalidRuntimeConfig {
        path: "env_config.interpreter".to_owned(),
        reason,
    };
    let element = &ctx.chain[ctx.current_index];
    if ctx.current_index == 0 {
        return Err(invalid(
            "a slot interpreter belongs to a runtime, not to the launched item".to_owned(),
        ));
    }
    if !authored_slot_ids(&element.parsed).contains(&slot_id) {
        return Err(EngineError::SlotInterpreterWithoutDeclaredSlot {
            runtime_ref: element.resolved_ref.clone(),
            slot_id: slot_id.to_owned(),
        });
    }
    let runtime_ref = element.resolved_ref.clone();
    let SlotPinnedArm::RealizationMember { realization_id, .. } = pinned;
    if realization_id != slot_id {
        return Err(invalid(format!(
            "the pinned arm must select realization `{slot_id}`, the slot's own, not `{realization_id}`"
        )));
    }
    let host_config = host.as_interpreter();
    if let InterpreterConfig::LocalBinary { var: Some(v), .. } = &host_config
        && is_reserved_env_name(v)
        && v != "RYEOS_PYTHON"
    {
        return Err(EngineError::ReservedEnvKey { key: v.clone() });
    }
    // Pure coordinate validation, as for a standalone realization member.
    let pinned_command = resolve_interpreter(&pinned.as_interpreter(), ctx.project_root)?;
    if ctx.template_ctx.interpreter.is_some() {
        // A nearer element already supplies the interpreter. The host arm is
        // never resolved for a losing declaration.
        return Ok(());
    }
    let InterpreterConfig::LocalBinary { var, .. } = &host_config else {
        unreachable!("the host arm is a local_binary")
    };
    let host_arm = match resolve_interpreter(&host_config, ctx.project_root) {
        Ok(command) => crate::contracts::SlotHostArm::Resolved {
            command,
            var: var.clone(),
        },
        Err(EngineError::RuntimeBinaryNotFound { binary }) => {
            crate::contracts::SlotHostArm::NotFound { binary }
        }
        Err(other) => return Err(other),
    };
    ctx.template_ctx.interpreter = Some(pinned_command.clone());
    ctx.spec_overrides.interpreter_owner_index = Some(ctx.current_index);
    ctx.spec_overrides.execution.slot_interpreter = Some(crate::contracts::SlotInterpreterPlan {
        slot_id: slot_id.to_owned(),
        runtime_ref,
        pinned_command,
        host: Some(host_arm),
        selected: None,
    });
    Ok(())
}

/// Apply `env_paths` mutations: prepend/append templated values to
/// the existing `VAR` (from `env`, falling back to the host-env
/// bindings), deduplicating against entries already present.
fn apply_env_paths(
    mutations: &HashMap<String, EnvPathMutation>,
    env: &mut HashMap<String, String>,
    env_sources: &mut HashMap<String, RuntimeEnvSource>,
    template_ctx: &crate::runtime::TemplateContext,
    host_env: &HostEnvBindings,
) -> Result<(), EngineError> {
    for (var_name, mutation) in mutations {
        let existing = env
            .get(var_name)
            .cloned()
            .or_else(|| host_env.values.get(var_name).cloned())
            .unwrap_or_default();
        let mut parts: Vec<String> = if existing.is_empty() {
            Vec::new()
        } else {
            existing.split(PATH_SEP).map(str::to_owned).collect()
        };
        parts.retain(|p| !p.is_empty());

        // Reverse so the first listed prepend ends up at index 0
        // (matches Python `for path in reversed(prepend): parts.insert(0, ...)`).
        for tmpl in mutation.prepend.iter().rev() {
            let resolved = expand_env_value(tmpl, template_ctx, host_env)?;
            if resolved.is_empty() || parts.iter().any(|p| p == &resolved) {
                continue;
            }
            parts.insert(0, resolved);
        }
        for tmpl in &mutation.append {
            let resolved = expand_env_value(tmpl, template_ctx, host_env)?;
            if resolved.is_empty() || parts.iter().any(|p| p == &resolved) {
                continue;
            }
            parts.push(resolved);
        }

        env.insert(var_name.clone(), parts.join(PATH_SEP));
        env_sources.insert(var_name.clone(), RuntimeEnvSource::RuntimePathMutation);
    }
    Ok(())
}

#[cfg(test)]
mod interpreter_resolution_tests {
    //! Pins the Python (and any `local_binary`) interpreter resolution
    //! order: env-var override → project-local search paths → PATH
    //! candidate. This is the contract documented in
    //! `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/runtimes/python-runtime-contract.md`.
    use super::*;
    use crate::contracts::{LogicalProject, LogicalProjectAbsence};
    use std::fs;

    /// The shipped Python runtimes exactly as authored.
    fn shipped_python_descriptors() -> [Value; 2] {
        [
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/tools/ryeos/core/runtimes/python/script.yaml",
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/tools/ryeos/core/runtimes/python/function.yaml",
            )),
        ]
        .map(|source| serde_yaml::from_str(source).unwrap())
    }

    /// The shipped Python runtimes reduced to their host arm: the slot
    /// interpreter is replaced by its `local_binary` host block and the slot
    /// declaration is dropped. The layering tests below exercise the plain
    /// interpreter mechanics, which a slot's host arm shares exactly.
    fn shared_python_descriptors() -> [Value; 2] {
        shipped_python_descriptors().map(|mut descriptor| {
            let interpreter = descriptor[KEY]["interpreter"].clone();
            assert_eq!(interpreter["type"], "slot");
            descriptor[KEY]["interpreter"] = interpreter["host"].clone();
            descriptor
                .as_object_mut()
                .unwrap()
                .remove("external_product_slots");
            descriptor
        })
    }

    fn realization_env(id: &str) -> Value {
        serde_json::json!({"interpreter": {
            "type": "realization_member",
            "realization_id": id,
            "relative_path": "python/bin/python3.14",
        }})
    }

    /// Exercise the real handler/compiler pipeline in plan-builder order:
    /// invoked item, optional wrapper, then the shared Python runtime. Only
    /// env_config/config blocks are selected; unrelated parser/source-admission
    /// contracts are deliberately outside this compiler unit fixture.
    fn compile_python_chain(
        root_env: Option<Value>,
        wrapper_env: Option<Value>,
        descriptor: Value,
    ) -> Result<crate::contracts::PlanSubprocessSpec, EngineError> {
        use crate::runtime::{ChainIntermediate, RuntimeHandlerRegistry, compile_with_handlers};
        use std::sync::Arc;

        let item = |name: &str, parsed: Value| ChainIntermediate {
            executor_id: format!("tool:test/{name}"),
            resolved_ref: format!("tool:test/{name}"),
            kind: "tool".to_owned(),
            source_path: PathBuf::from(format!("/sealed/.ryeos/tools/test/{name}.yaml")),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "compiler-fixture".to_owned(),
            },
            parsed,
        };
        let mut root = serde_json::json!({});
        if let Some(env) = root_env {
            root[KEY] = env;
        }
        let mut chain = vec![item("invoked", root)];
        if let Some(env) = wrapper_env {
            chain.push(item("wrapper", serde_json::json!({"env_config": env})));
        }
        let mut python = serde_json::json!({
            "env_config": descriptor[KEY],
            "config": descriptor["config"],
        });
        for key in ["external_content", "external_product_slots"] {
            if let Some(value) = descriptor.get(key) {
                python[key] = value.clone();
            }
        }
        chain.push(item("python", python));
        let chain_ids: Vec<_> = chain.iter().map(|item| item.executor_id.clone()).collect();
        let parsers = crate::parsers::ParserDispatcher::new(
            crate::parsers::ParserRegistry::empty(),
            Arc::new(crate::handlers::HandlerRegistry::empty()),
        );
        let kinds = crate::kind_registry::KindRegistry::empty();
        let trust = crate::trust::TrustStore::empty();
        compile_with_handlers(
            &chain,
            &chain[0].source_path,
            &chain_ids,
            // The kind owns `external_content`; it is not a runtime-handler block.
            &[
                "external_content".to_owned(),
                "external_product_slots".to_owned(),
            ],
            &RuntimeHandlerRegistry::with_builtins(),
            &serde_json::json!({"value": 7}),
            &HashMap::new(),
            &HostEnvBindings::default(),
            Some(Path::new("/sealed")),
            &parsers,
            &kinds,
            &trust,
            &trust,
            &crate::item_resolution::ResolutionRoots::from_flat(
                None,
                vec![],
                LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            ),
            crate::resolution::TrustClass::TrustedProject,
            None,
            None,
        )
    }

    #[test]
    fn invoked_realization_wins_over_wrapper_and_shared_python_interpreters() {
        for descriptor in shared_python_descriptors() {
            let expected_config: crate::runtime::handlers::runtime_config::RuntimeConfig =
                serde_json::from_value(descriptor["config"].clone()).unwrap();
            let spec = compile_python_chain(
                Some(realization_env("invoked")),
                Some(realization_env("wrapper")),
                descriptor.clone(),
            )
            .unwrap();
            assert_eq!(spec.cmd, "realization:invoked/python/bin/python3.14");
            assert!(spec.verified_command.is_none());
            let default_var = descriptor[KEY]["interpreter"]["var"].as_str().unwrap();
            assert!(!spec.env.contains_key(default_var));
            assert!(!spec.env_sources.contains_key(default_var));
            assert_eq!(spec.env["PYTHONUNBUFFERED"], "1");
            assert_eq!(spec.args.len(), expected_config.args.len());
            let source = expected_config
                .args
                .iter()
                .find_map(|argument| match argument {
                    crate::runtime::RuntimeArgument::Literal(value) => Some(&value.literal),
                    _ => None,
                })
                .unwrap();
            assert!(
                spec.args
                    .contains(&crate::contracts::PlanArgument::literal(source))
            );
            // These tool runtimes consume ${tool_path}, not the distinct
            // ${source.entry} persistent-session binding. The compiler must
            // preserve the invoked item's exact logical path; isolation's
            // existing verified-code rewrite/handoff later seals that path.
            let tool_path_positions: Vec<_> = expected_config
                .args
                .iter()
                .enumerate()
                .filter_map(|(index, argument)| {
                    (argument
                        == &crate::runtime::RuntimeArgument::Template("${tool_path}".to_owned()))
                        .then_some(index)
                })
                .collect();
            assert_eq!(tool_path_positions.len(), 1);
            assert_eq!(
                spec.args[tool_path_positions[0]],
                crate::contracts::PlanArgument::literal("/sealed/.ryeos/tools/test/invoked.yaml"),
            );
            assert!(
                spec.args
                    .contains(&crate::contracts::PlanArgument::literal("-B"))
            );
            assert!(spec.stdin.is_some());
        }
    }

    #[test]
    fn wrapper_interpreter_is_selected_when_invoked_item_has_only_environment() {
        for mut descriptor in shared_python_descriptors() {
            descriptor[KEY]["env_paths"] = serde_json::json!({
                "BUILD_PATH": {"prepend": ["${runtime_dir}/bin"]}
            });
            let mut wrapper = realization_env("wrapper");
            wrapper["env"] = serde_json::json!({"LAYER": "wrapper"});
            wrapper["env_paths"] = serde_json::json!({"BUILD_PATH": {"append": ["wrapper"]}});
            let spec = compile_python_chain(
                Some(serde_json::json!({"env": {"LAYER": "root", "BUILD_PATH": "root"}})),
                Some(wrapper),
                descriptor,
            )
            .unwrap();
            assert_eq!(spec.cmd, "realization:wrapper/python/bin/python3.14");
            assert_eq!(spec.env["LAYER"], "wrapper");
            assert_eq!(
                spec.env["BUILD_PATH"],
                "/sealed/.ryeos/tools/test/bin:root:wrapper"
            );
        }
    }

    #[test]
    fn realization_command_records_the_chain_element_that_supplied_the_interpreter() {
        use crate::contracts::RealizationCommandOwner;
        for descriptor in shared_python_descriptors() {
            // Invoked item wins: root-owned.
            let spec = compile_python_chain(
                Some(realization_env("invoked")),
                Some(realization_env("wrapper")),
                descriptor.clone(),
            )
            .unwrap();
            assert_eq!(
                spec.execution.realization_command_owner,
                Some(RealizationCommandOwner::Root)
            );
            // Wrapper wins over the shared runtime: owned by chain element 1.
            let spec =
                compile_python_chain(None, Some(realization_env("wrapper")), descriptor.clone())
                    .unwrap();
            let Some(RealizationCommandOwner::Runtime {
                chain_index,
                resolved_ref,
                authored,
                ..
            }) = spec.execution.realization_command_owner
            else {
                panic!("wrapper-supplied command must be runtime-owned");
            };
            assert_eq!(chain_index, 1);
            assert_eq!(resolved_ref, "tool:test/wrapper");
            assert_eq!(authored, serde_json::json!({}));
            // Only the shared runtime selects one: owned by the last element,
            // carrying its authored content fields and nothing else.
            let mut shared = descriptor.clone();
            shared[KEY] = realization_env("shared");
            shared["external_content"] = serde_json::json!([{"id": "shared"}]);
            let spec = compile_python_chain(None, None, shared).unwrap();
            let Some(RealizationCommandOwner::Runtime {
                chain_index,
                authored,
                ..
            }) = spec.execution.realization_command_owner
            else {
                panic!("shared-runtime command must be runtime-owned");
            };
            assert_eq!(chain_index, 1);
            assert_eq!(
                authored,
                serde_json::json!({"external_content": [{"id": "shared"}]})
            );
        }
    }

    #[test]
    fn losing_local_default_is_never_resolved_and_never_injects_its_var() {
        for mut descriptor in shared_python_descriptors() {
            // No possible local resolution: applying the shared default would
            // fail even on a host with Python installed. No process env edits.
            descriptor[KEY]["interpreter"]["var"] = Value::Null;
            descriptor[KEY]["interpreter"]["path_candidates"] = serde_json::json!([]);
            let spec =
                compile_python_chain(Some(realization_env("invoked")), None, descriptor).unwrap();
            assert_eq!(spec.cmd, "realization:invoked/python/bin/python3.14");
        }
    }

    #[test]
    fn shared_local_interpreter_remains_the_default_without_a_nearer_selection() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("python-fixture");
        fs::write(&executable, b"not executed").unwrap();
        let expected = fs::canonicalize(&executable)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for mut descriptor in shared_python_descriptors() {
            // Keep the real descriptor's local selection lane, supplying one
            // deterministic fixture candidate rather than requiring host Python.
            descriptor[KEY]["interpreter"]["var"] = Value::Null;
            descriptor[KEY]["interpreter"]["path_candidates"] = serde_json::json!([executable]);
            let spec = compile_python_chain(None, None, descriptor.clone()).unwrap();
            assert_eq!(spec.cmd, expected);

            let spec = compile_python_chain(
                Some(serde_json::json!({"interpreter": descriptor[KEY]["interpreter"]})),
                Some(realization_env("wrapper")),
                descriptor,
            )
            .unwrap();
            assert_eq!(
                spec.cmd, expected,
                "nearest explicit local selection must also win"
            );
        }
    }

    #[test]
    fn losing_interpreter_blocks_still_receive_closed_validation() {
        for baseline in shared_python_descriptors() {
            for invalid in [
                serde_json::json!({"interpreter": {"type": "realization_member", "realization_id": "x", "relative_path": "../escape"}}),
                serde_json::json!({"interpreter": {"type": "local_binary", "binary": "python", "var": "RYEOS_SECRET"}}),
                serde_json::json!({"interpreter": {"type": "local_binary", "binary": "python", "fallback": "python3"}}),
                serde_json::json!({"interpreter": null, "unknown_environment_field": true}),
            ] {
                let mut descriptor = baseline.clone();
                descriptor[KEY] = invalid;
                assert!(
                    compile_python_chain(Some(realization_env("invoked")), None, descriptor)
                        .is_err()
                );
            }
        }
    }

    /// Mirrors the Python runtime descriptors' interpreter block.
    fn python_like(var: Option<&str>) -> InterpreterConfig {
        InterpreterConfig::LocalBinary {
            binary: "python".into(),
            candidates: vec!["python3".into()],
            search_paths: vec![".venv/bin".into(), ".venv/Scripts".into()],
            var: var.map(String::from),
            path_candidates: vec!["python3".into()],
        }
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    #[test]
    fn resolves_project_venv_interpreter_over_path() {
        let root = tempfile::tempdir().unwrap();
        let py = root.path().join(".venv/bin/python3");
        touch(&py);
        let got = resolve_interpreter(&python_like(None), Some(root.path())).unwrap();
        assert_eq!(got, py.to_string_lossy());
    }

    #[test]
    fn prefers_venv_bin_over_scripts_and_binary_over_candidate() {
        // `.venv/bin` is searched before `.venv/Scripts`, and the primary
        // `binary` name before any `candidates`.
        let root = tempfile::tempdir().unwrap();
        touch(&root.path().join(".venv/Scripts/python3"));
        touch(&root.path().join(".venv/bin/python"));
        let got = resolve_interpreter(&python_like(None), Some(root.path())).unwrap();
        assert_eq!(got, root.path().join(".venv/bin/python").to_string_lossy());
    }

    #[test]
    fn falls_back_to_path_candidate_when_no_venv() {
        let root = tempfile::tempdir().unwrap();
        let got = resolve_interpreter(&python_like(None), Some(root.path())).unwrap();
        assert_eq!(Path::new(&got), resolve_path_candidate("python3").unwrap());
    }

    #[test]
    fn an_absent_path_searches_the_fixed_system_locations() {
        // A host-service supervised node runs with an empty environment.
        let expected = resolve_path_candidate_in("sh", Some("/bin:/usr/bin".into()));
        assert!(
            expected.is_some(),
            "test host has no /bin/sh or /usr/bin/sh"
        );
        assert_eq!(resolve_path_candidate_in("sh", None), expected);
        assert_eq!(
            resolve_path_candidate_in("ryeos-no-such-interpreter", None),
            None
        );
    }

    #[test]
    fn falls_back_to_path_candidate_when_no_project_root() {
        let got = resolve_interpreter(&python_like(None), None).unwrap();
        assert_eq!(Path::new(&got), resolve_path_candidate("python3").unwrap());
    }

    #[test]
    fn env_var_override_wins_over_venv_and_path() {
        let var = "RYE_PYTHON_OVERRIDE_INTERP_TEST";
        let root = tempfile::tempdir().unwrap();
        touch(&root.path().join(".venv/bin/python3"));
        let got =
            resolve_interpreter_with_env(&python_like(Some(var)), Some(root.path()), |name| {
                (name == var).then(|| "/custom/python".to_string())
            });
        assert_eq!(got.unwrap(), "/custom/python");
    }

    #[test]
    fn realization_interpreter_preserves_symbolic_command_without_host_resolution() {
        let config: InterpreterConfig = serde_json::from_value(serde_json::json!({
            "type": "realization_member",
            "realization_id": "python",
            "relative_path": "python/bin/python3.14",
        }))
        .unwrap();
        let resolved = resolve_interpreter_with_env(
            &config,
            Some(Path::new("/does-not-exist/project")),
            |_| panic!("realization selection must not read the host environment"),
        )
        .unwrap();
        assert_eq!(resolved, "realization:python/python/bin/python3.14");

        let mut context = crate::runtime::TemplateContext::new("/sealed/tool.py".into());
        context.interpreter = Some(resolved.clone());
        assert_eq!(
            crate::runtime::expand_template("${interpreter}", &context).unwrap(),
            resolved,
        );
        assert_eq!(
            crate::external_content::parse_realization_command_ref(&resolved)
                .unwrap()
                .unwrap(),
            crate::external_content::ExternalRealizationCommandRef {
                realization_id: "python".to_owned(),
                relative_path: "python/bin/python3.14".to_owned(),
            },
        );
    }

    #[test]
    fn realization_interpreter_rejects_noncanonical_coordinates() {
        for (realization_id, relative_path) in [
            ("", "bin/python"),
            ("Python", "bin/python"),
            ("python/other", "bin/python"),
            ("python", ""),
            ("python", "/usr/bin/python"),
            ("python", "../bin/python"),
            ("python", "bin/../python"),
            ("python", "bin//python"),
            ("python", "bin/python/"),
        ] {
            let config = InterpreterConfig::RealizationMember {
                realization_id: realization_id.to_owned(),
                relative_path: relative_path.to_owned(),
            };
            assert!(
                resolve_interpreter_with_env(&config, None, |_| {
                    panic!("invalid realization selection must not fall back to host resolution")
                })
                .is_err(),
                "accepted {realization_id:?}/{relative_path:?}",
            );
        }
    }

    #[test]
    fn realization_interpreter_has_no_local_fallback_or_argv_fields() {
        let baseline = serde_json::json!({
            "type": "realization_member",
            "realization_id": "python",
            "relative_path": "python/bin/python3.14",
        });
        for (field, value) in [
            ("binary", serde_json::json!("python3")),
            ("candidates", serde_json::json!(["python3"])),
            ("search_paths", serde_json::json!([".venv/bin"])),
            ("path_candidates", serde_json::json!(["python3"])),
            ("var", serde_json::json!("RYE_PYTHON")),
            ("args", serde_json::json!(["--library-path", "/usr/lib"])),
        ] {
            let mut config = baseline.clone();
            config[field] = value;
            assert!(serde_json::from_value::<InterpreterConfig>(config).is_err());
        }
        for field in ["realization_id", "relative_path"] {
            let mut config = baseline.clone();
            config.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<InterpreterConfig>(config).is_err());
        }
    }

    #[test]
    fn shared_python_descriptors_disable_bytecode_in_isolated_mode() {
        // -I ignores Python environment options, so the direct invocation
        // must carry -B rather than relying on PYTHONDONTWRITEBYTECODE.
        for descriptor in shared_python_descriptors() {
            let runtime: crate::runtime::handlers::runtime_config::RuntimeConfig =
                serde_json::from_value(descriptor["config"].clone()).unwrap();
            assert_eq!(runtime.command, "${interpreter}");
            use crate::runtime::handlers::runtime_config::RuntimeArgument;
            let prefix: Vec<_> = runtime
                .args
                .iter()
                .take_while(|argument| **argument != RuntimeArgument::Template("-c".to_owned()))
                .collect();
            assert!(prefix.contains(&&RuntimeArgument::Template("-I".to_owned())));
            assert!(prefix.contains(&&RuntimeArgument::Template("-B".to_owned())));
            assert!(matches!(
                runtime.args.get(prefix.len() + 1),
                Some(RuntimeArgument::Literal(_)),
            ));
        }
    }

    fn slot_descriptor(slot_id: &str, host: Value) -> Value {
        serde_json::json!({
            "external_product_slots": [{
                "id": "python",
                "relationship_ref": "config:test/runtime-products",
                "relationship": "runtime_to_qualified_runtime",
                "kind": "tree",
                "mount_root": "execution_runtime",
                "mount": "python",
            }],
            "env_config": {"interpreter": {
                "type": "slot",
                "slot_id": slot_id,
                "pinned": {
                    "type": "realization_member",
                    "realization_id": "python",
                    "relative_path": "python/bin/python3.14",
                },
                "host": host,
            }},
            "config": {"command": "${interpreter}", "args": ["-c", "pass"]},
        })
    }

    fn host_arm(var: &str) -> Value {
        serde_json::json!({
            "type": "local_binary",
            "binary": "python",
            "candidates": ["python3"],
            "var": var,
            "path_candidates": ["sh"],
        })
    }

    #[test]
    fn a_slot_interpreter_carries_both_arms_and_defaults_to_the_pinned_command() {
        // `PATH` is set in the test process, so the host arm resolves by
        // reading the environment; the pinned arm must not.
        let spec =
            compile_python_chain(None, None, slot_descriptor("python", host_arm("PATH"))).unwrap();
        let slot = spec.execution.slot_interpreter.as_ref().unwrap();
        assert_eq!(slot.slot_id, "python");
        assert_eq!(slot.runtime_ref, "tool:test/python");
        assert_eq!(
            slot.pinned_command,
            "realization:python/python/bin/python3.14"
        );
        assert_eq!(slot.selected, None);
        // Until an arm is chosen the command is the pinned one, so a plan
        // that is never selected cannot run the host interpreter.
        assert_eq!(spec.cmd, slot.pinned_command);
        assert!(spec.env.is_empty(), "no host variable is exported yet");
        assert!(matches!(
            spec.execution.realization_command_owner,
            Some(crate::contracts::RealizationCommandOwner::Runtime { chain_index: 1, .. })
        ));
        // The host arm is exactly what the standalone local_binary resolves
        // for the same environment.
        let standalone = InterpreterConfig::LocalBinary {
            binary: "python".to_owned(),
            candidates: vec!["python3".to_owned()],
            search_paths: Vec::new(),
            var: Some("PATH".to_owned()),
            path_candidates: vec!["sh".to_owned()],
        };
        let expected = resolve_interpreter(&standalone, Some(Path::new("/sealed"))).unwrap();
        assert_eq!(
            slot.host,
            Some(crate::contracts::SlotHostArm::Resolved {
                command: expected,
                var: Some("PATH".to_owned()),
            })
        );
    }

    #[test]
    fn an_unresolvable_host_arm_does_not_stop_the_plan_from_compiling() {
        let mut host = host_arm("RYE_TEST_NO_SUCH_PYTHON_VAR");
        host["binary"] = serde_json::json!("python");
        host["path_candidates"] = serde_json::json!(["ryeos-test-no-such-interpreter"]);
        let spec = compile_python_chain(None, None, slot_descriptor("python", host)).unwrap();
        assert_eq!(
            spec.execution.slot_interpreter.unwrap().host,
            Some(crate::contracts::SlotHostArm::NotFound {
                binary: "python".to_owned()
            })
        );
    }

    #[test]
    fn a_slot_interpreter_with_no_declared_slot_is_refused() {
        let mut descriptor = slot_descriptor("python", host_arm("RYE_PYTHON"));
        descriptor["external_product_slots"] = serde_json::json!([]);
        assert!(matches!(
            compile_python_chain(None, None, descriptor).unwrap_err(),
            EngineError::SlotInterpreterWithoutDeclaredSlot { .. }
        ));
        let mut elsewhere = slot_descriptor("python", host_arm("RYE_PYTHON"));
        elsewhere["env_config"]["interpreter"]["slot_id"] = serde_json::json!("native");
        assert!(matches!(
            compile_python_chain(None, None, elsewhere).unwrap_err(),
            EngineError::SlotInterpreterWithoutDeclaredSlot { slot_id, .. } if slot_id == "native"
        ));
    }

    #[test]
    fn a_declared_slot_without_a_slot_interpreter_is_refused() {
        for interpreter in [
            serde_json::json!({
                "type": "local_binary", "binary": "python", "var": "RYE_PYTHON",
                "path_candidates": ["python3"],
            }),
            serde_json::json!({
                "type": "realization_member", "realization_id": "python",
                "relative_path": "python/bin/python3.14",
            }),
        ] {
            let mut descriptor = slot_descriptor("python", host_arm("RYE_PYTHON"));
            descriptor["env_config"]["interpreter"] = interpreter;
            assert!(matches!(
                compile_python_chain(None, None, descriptor).unwrap_err(),
                EngineError::DeclaredSlotWithoutSlotInterpreter { runtime_ref }
                    if runtime_ref == "tool:test/python"
            ));
        }
        // No interpreter at all is refused too.
        let mut none = slot_descriptor("python", host_arm("RYE_PYTHON"));
        none["env_config"] = serde_json::json!({"env": {"A": "1"}});
        assert!(matches!(
            compile_python_chain(None, None, none).unwrap_err(),
            EngineError::DeclaredSlotWithoutSlotInterpreter { .. }
        ));
    }

    #[test]
    fn both_arms_are_validated_as_their_standalone_types_are() {
        let broken = |edit: &dyn Fn(&mut Value)| {
            let mut descriptor = slot_descriptor("python", host_arm("RYE_PYTHON"));
            edit(&mut descriptor["env_config"]["interpreter"]);
            compile_python_chain(None, None, descriptor).unwrap_err()
        };
        // Pinned arm: non-canonical coordinates, a foreign realization id,
        // the wrong type and unknown fields.
        assert!(matches!(
            broken(&|i| i["pinned"]["relative_path"] = serde_json::json!("../python3")),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| i["pinned"]["realization_id"] = serde_json::json!("other")),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| i["pinned"] = host_arm("RYE_PYTHON")),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| i["pinned"]["args"] = serde_json::json!(["--x"])),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        // Host arm: reserved variable, the wrong type and unknown fields.
        assert!(matches!(
            broken(&|i| i["host"]["var"] = serde_json::json!("RYEOS_SECRET")),
            EngineError::ReservedEnvKey { .. }
        ));
        assert!(matches!(
            broken(&|i| i["host"] = serde_json::json!({
                "type": "realization_member", "realization_id": "python",
                "relative_path": "python/bin/python3.14",
            })),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| i["host"]["args"] = serde_json::json!(["--x"])),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        // The slot interpreter itself is closed, and neither arm may be absent.
        assert!(matches!(
            broken(&|i| i["fallback"] = serde_json::json!("host")),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| {
                i.as_object_mut().unwrap().remove("host");
            }),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        assert!(matches!(
            broken(&|i| {
                i.as_object_mut().unwrap().remove("pinned");
            }),
            EngineError::InvalidRuntimeConfig { .. }
        ));
    }

    #[test]
    fn a_nearer_interpreter_still_wins_over_a_runtime_slot_interpreter() {
        let spec = compile_python_chain(
            Some(realization_env("invoked")),
            None,
            slot_descriptor("python", host_arm("PATH")),
        )
        .unwrap();
        assert_eq!(spec.cmd, "realization:invoked/python/bin/python3.14");
        assert!(spec.execution.slot_interpreter.is_none());
        assert!(matches!(
            spec.execution.realization_command_owner,
            Some(crate::contracts::RealizationCommandOwner::Root)
        ));
        // The losing slot interpreter is still validated.
        let mut bad = slot_descriptor("python", host_arm("PATH"));
        bad["external_product_slots"] = serde_json::json!([]);
        assert!(compile_python_chain(Some(realization_env("invoked")), None, bad).is_err());
    }

    #[test]
    fn a_slot_interpreter_must_be_the_whole_command() {
        let mut inline = slot_descriptor("python", host_arm("PATH"));
        inline["config"]["args"] = serde_json::json!(["${interpreter}", "-c", "pass"]);
        assert!(matches!(
            compile_python_chain(None, None, inline).unwrap_err(),
            EngineError::InvalidRuntimeConfig { .. }
        ));
        let mut prefixed = slot_descriptor("python", host_arm("PATH"));
        prefixed["config"]["command"] = serde_json::json!("${interpreter}x");
        assert!(compile_python_chain(None, None, prefixed).is_err());
    }

    /// The two shipped Python runtimes state one slot and one slot
    /// interpreter, and the two agree: the interpreter's slot is declared, its
    /// pinned arm selects that slot's realization, and its host arm is the
    /// `RYE_PYTHON` local interpreter. Either both runtimes still use a plain
    /// interpreter and declare no slot, or both use the slot form.
    #[test]
    fn the_shipped_python_runtimes_declare_their_slot_and_interpret_it() {
        let [script, function] = shipped_python_descriptors();
        let shape = |descriptor: &Value| -> Option<(Value, Value)> {
            let slots = descriptor
                .get("external_product_slots")
                .and_then(Value::as_array)
                .filter(|slots| !slots.is_empty());
            let interpreter = &descriptor[KEY]["interpreter"];
            let is_slot = interpreter["type"] == "slot";
            assert_eq!(
                slots.is_some(),
                is_slot,
                "slot and slot interpreter go together"
            );
            let slots = slots?;
            assert_eq!(slots.len(), 1);
            let slot = &slots[0];
            assert_eq!(slot["id"], "python");
            assert_eq!(slot["mount_root"], "execution_runtime");
            assert_eq!(slot["relationship"], "runtime_to_qualified_runtime");
            assert_eq!(interpreter["slot_id"], slot["id"]);
            assert_eq!(interpreter["pinned"]["type"], "realization_member");
            assert_eq!(interpreter["pinned"]["realization_id"], slot["id"]);
            assert_eq!(
                interpreter["pinned"]["relative_path"],
                "python/bin/python3.14"
            );
            assert_eq!(interpreter["host"]["type"], "local_binary");
            assert_eq!(interpreter["host"]["var"], "RYE_PYTHON");
            serde_json::from_value::<InterpreterConfig>(interpreter.clone()).unwrap();
            Some((slot.clone(), interpreter.clone()))
        };
        let (script_shape, function_shape) = (shape(&script), shape(&function));
        assert_eq!(script_shape.is_some(), function_shape.is_some());
        if let (
            Some((script_slot, script_interpreter)),
            Some((function_slot, function_interpreter)),
        ) = (script_shape, function_shape)
        {
            assert_eq!(script_slot, function_slot);
            assert_eq!(script_interpreter, function_interpreter);
        }
    }
}
