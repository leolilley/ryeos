//! Shared tool import dry-run for `env-check` and `doctor`.
//!
//! Compiles the SAME plan a real launch would (`Engine::build_plan`), and for a
//! python-function tool runs a bounded subprocess that reproduces the runtime's
//! exact `sys.path` and imports the tool module WITHOUT calling `execute`.
//!
//! It needs an `Engine` plus the node's immutable isolation snapshot — never
//! daemon secrets or callback tokens (an import probe doesn't use them) — so
//! the daemon `tool/env-check` handler and offline `ryeos doctor` share one
//! implementation. Execution is via the synchronous, bounded `lillux::run`,
//! after the request passes through the same isolation launch boundary as a real
//! tool process.

use serde_json::{Value, json};

use crate::contracts::{ExecutionHints, PlanArgument, PlanContext, PlanNode, VerifiedItem};
use crate::engine::Engine;
use crate::isolation::{IsolationLaunchContext, IsolationRuntime};

/// Wall-clock cap (seconds) on the import dry-run subprocess.
const IMPORT_TIMEOUT_SECS: f64 = 20.0;
/// Char cap on captured stderr (tool top-level noise / tracebacks).
const STDERR_CAP: usize = 8 * 1024;

/// Import-only variant of the python-function runtime bootstrap
/// (`bundles/core/.ryeos/tools/ryeos/core/runtimes/python/function.yaml`). It
/// reproduces the runtime's exact `sys.path` (tool_dir, bundle_tool_root,
/// bundle_tool_root/lib, runtime_dir/lib) and imports the tool module, but does
/// NOT call `execute`. Importing still runs module top-level code — same as a
/// real launch's import step. The structured result is written to the saved
/// stdout fd while the module's own stdout is redirected to stderr, mirroring
/// the runtime's result-channel isolation so tool prints never corrupt it.
pub const IMPORT_PROBE: &str = r#"
import os,sys,json,importlib.util
from pathlib import Path
_saved=os.dup(1)
os.set_inheritable(_saved,False)
os.dup2(2,1)
sys.stdout=sys.stderr
def prepend(path):
    value=str(path)
    if value and value not in sys.path:sys.path.insert(0,value)
result={"import_ok":False}
try:
    tool_path=Path(sys.argv[1]).resolve()
    runtime_lib=Path(sys.argv[2]).resolve()
    tools_root=None
    for candidate in [tool_path.parent,*tool_path.parents]:
        if candidate.name=="tools" and candidate.parent.name==".ryeos":
            tools_root=candidate;break
    if tools_root is None:
        raise RuntimeError("tool is not under .ryeos/tools: "+str(tool_path))
    rel=tool_path.relative_to(tools_root)
    bundle_tool_root=tools_root/rel.parts[0]
    tool_dir=tool_path.parent
    for path in reversed([tool_dir,bundle_tool_root,bundle_tool_root/"lib",runtime_lib]):prepend(path)
    spec=importlib.util.spec_from_file_location("tool",str(tool_path))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result["import_ok"]=True
    result["has_execute"]=callable(getattr(mod,"execute",None))
except ModuleNotFoundError as e:
    name=getattr(e,"name",None)
    result["import_error"]=("ModuleNotFoundError: missing module '"+name+"'") if name else ("ModuleNotFoundError: "+str(e))
except Exception as e:
    result["import_error"]=type(e).__name__+": "+str(e)
result["in_venv"]=sys.prefix!=sys.base_prefix
result["interpreter"]=sys.executable
pkgs=set()
try:
    import site
    for sp in (site.getsitepackages() if hasattr(site,"getsitepackages") else []):
        try:
            for entry in os.listdir(sp):
                if entry.endswith((".dist-info",".egg-info")):pkgs.add(entry.split("-")[0].lower())
        except Exception:pass
except Exception:pass
result["package_count"]=len(pkgs)
os.write(_saved,json.dumps(result).encode())
"#;

/// Best-effort import dry-run for a verified item. Never errors: returns a JSON
/// object tagged with an `import_check` scope, and for a python-function tool
/// `interpreter` / `venv_populated` / `import_ok` / `import_error` /
/// `has_execute`. `required_secrets` are dropped from the probe env by name as
/// belt-and-suspenders (the plan-build env carries no secret values anyway).
/// Callers supply the same canonical, externally-authorized launch facts used
/// for a real tool spawn, including the already-verified root item identity.
pub fn import_dry_run(
    engine: &Engine,
    plan_ctx: &PlanContext,
    verified: &VerifiedItem,
    required_secrets: &[String],
    isolation: &IsolationRuntime,
    isolation_context: IsolationLaunchContext<'_>,
) -> Value {
    // An import can execute arbitrary module initialization. It is not an
    // authority-free diagnostic: use the same signed projections and refuse
    // when this probe cannot supply the required captured launch authority.
    let plan = match engine.with_checked_bundle_generation(|generation| -> anyhow::Result<_> {
        let effective = generation.effective_item(crate::engine::EffectiveItemRequest {
            logical_project: crate::contracts::unestablished_project(&plan_ctx.subject_resolution_authority),
            item_ref: verified.resolved.canonical_ref.clone(),
            expected_kind: Some(verified.resolved.kind.clone()),
            project_root: match &plan_ctx.project_context {
                crate::contracts::ProjectContext::LocalPath { path } => Some(path.clone()),
                _ => None,
            },
            subject_resolution_authority: plan_ctx.subject_resolution_authority.clone(),
        })?;
        if effective.source.content_hash != verified.resolved.content_hash {
            anyhow::bail!("import-check subject changed after verification");
        }
        let execution = engine.kinds.get(&verified.resolved.kind)
            .and_then(|schema| schema.execution.as_ref())
            .ok_or_else(|| anyhow::anyhow!("import-check subject has no execution contract"))?;
        let selected = crate::protocols::select_listed_protocol(
            execution,
            &effective.composed_value,
            &engine.protocols,
            isolation,
        )?;
        let filesystem = execution
            .project_filesystem_authority_ceiling_selected(
                &effective.composed_value,
                selected.and_then(|selected| selected.holding),
            )?
            .intersect(isolation_context.filesystem_authority_ceiling);
        let network = execution.project_network_authority_ceiling(&effective.composed_value)?
            .intersect(isolation_context.network_authority_ceiling);
        if filesystem == crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution {
            anyhow::bail!("import probe cannot provide captured execution admission; run the admitted tool instead");
        }
        let mut plan = generation.build_plan(
            plan_ctx, verified, &json!({}), &ExecutionHints::default(), None, filesystem, selected,
        )?;
        plan.network_authority_ceiling = plan.network_authority_ceiling.intersect(network);
        if plan.filesystem_authority_ceiling == crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution {
            anyhow::bail!("import probe cannot provide the captured plan's execution authority");
        }
        Ok(plan)
    }) {
        Ok(p) => p,
        Err(e) => {
            return json!({
                "import_check": "unavailable",
                "import_check_reason": format!("could not build execution plan: {e}"),
            });
        }
    };

    let Some(spec) = plan.nodes.iter().find_map(|n| match n {
        PlanNode::DispatchSubprocess { spec, .. } => Some(spec),
        _ => None,
    }) else {
        return json!({ "import_check": "n/a" });
    };

    // Detect the python-function runtime by its bootstrap signature, which
    // fixes the arg layout `[-I, -u, -c, <script>, tool_path, runtime_lib,
    // project_path]`. Anything else is out of scope for the import probe.
    let dash_c = spec
        .args
        .iter()
        .position(|argument| argument.literal_value() == Some("-c"));
    let is_python_function = dash_c.is_some_and(|i| {
        spec.args
            .get(i + 1)
            .and_then(PlanArgument::literal_value)
            .is_some_and(|value| value.contains("spec_from_file_location"))
    });
    if !is_python_function {
        return json!({
            "import_check": "n/a",
            "interpreter": spec.cmd,
            "note": "import dry-run covers the python function runtime only; this item uses a different runtime and was not import-checked",
        });
    }
    let dash_c = dash_c.expect("checked by is_python_function");

    // Swap only the bootstrap `-c` payload for the import-only probe; the
    // trailing tool_path / runtime_lib / project_path args are preserved so the
    // probe's `sys.path` matches the real launch exactly.
    let mut args = spec.args.clone();
    args[dash_c + 1] = PlanArgument::literal(IMPORT_PROBE);
    let args = match args
        .into_iter()
        .map(|argument| match argument {
            PlanArgument::Literal { value } => Ok(value),
            PlanArgument::AdmittedSourceEntry
            | PlanArgument::AdmittedSourceMember { .. }
            | PlanArgument::AdmittedExecutionProjectFile { .. } => Err(()),
        })
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(args) => args,
        Err(()) => {
            return json!({
                "import_check": "n/a",
                "interpreter": spec.cmd,
                "note": "import dry-run cannot bind an admitted source entry outside launch admission",
            });
        }
    };

    let envs: Vec<(String, String)> = spec
        .env
        .iter()
        .filter(|(k, _)| !required_secrets.iter().any(|s| s == *k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut verified_code = isolation_context.verified_code.to_vec();
    if let Some(command) = &spec.verified_command {
        let command = command.code();
        if !verified_code.contains(command) {
            verified_code.push(command.clone());
        }
    }
    let isolation_context = IsolationLaunchContext {
        filesystem_authority_ceiling: isolation_context
            .filesystem_authority_ceiling
            .intersect(plan.filesystem_authority_ceiling),
        network_authority_ceiling: isolation_context
            .network_authority_ceiling
            .intersect(plan.network_authority_ceiling),
        verified_code: &verified_code,
        verified_command: spec
            .verified_command
            .as_ref()
            .map(|command| command.code() as &dyn crate::isolation::IsolationCommandAuthority),
        ..isolation_context
    };

    run_probe(
        &spec.cmd,
        args,
        spec.cwd.as_ref().map(|p| p.to_string_lossy().to_string()),
        envs,
        isolation,
        isolation_context,
    )
}

/// Run the prepared import probe in `interpreter` and shape the result. `args`
/// must already carry the probe as the `-c` payload followed by
/// tool_path / runtime_lib / project_path.
fn run_probe(
    interpreter: &str,
    args: Vec<String>,
    cwd: Option<String>,
    envs: Vec<(String, String)>,
    isolation: &IsolationRuntime,
    isolation_context: IsolationLaunchContext<'_>,
) -> Value {
    let request = lillux::SubprocessRequest {
        cmd: interpreter.to_string(),
        argv0: None,
        args,
        cwd,
        envs,
        stdin_data: None,
        timeout: IMPORT_TIMEOUT_SECS,
        limits: None,
        inherited_fds: Vec::new(),
        inherited_fd_mappings: Vec::new(),
        supervised_status: None,
    };
    let request = match isolation.apply(request, isolation_context) {
        Ok(request) => request,
        Err(error) => {
            return json!({
                "import_check": "unavailable",
                "import_check_reason": format!("isolation refused import probe: {error}"),
            });
        }
    };
    let result = lillux::run(request);
    shape_probe_result(interpreter, result)
}

fn shape_probe_result(interpreter: &str, result: lillux::SubprocessResult) -> Value {
    if result.timed_out {
        return json!({
            "import_check": "python_function",
            "interpreter": interpreter,
            "import_ok": false,
            "import_error": format!("import timed out after {IMPORT_TIMEOUT_SECS}s"),
        });
    }

    let probe: Value = serde_json::from_str(result.stdout.trim()).unwrap_or(Value::Null);
    let Some(obj) = probe.as_object() else {
        let tail: String = result
            .stderr
            .chars()
            .rev()
            .take(STDERR_CAP)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return json!({
            "import_check": "python_function",
            "interpreter": interpreter,
            "import_ok": false,
            "import_error": format!("probe produced no result; stderr tail: {}", tail.trim()),
        });
    };

    let import_ok = obj
        .get("import_ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let in_venv = obj.get("in_venv").and_then(Value::as_bool).unwrap_or(false);
    let package_count = obj
        .get("package_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let resolved_interpreter = obj
        .get("interpreter")
        .and_then(Value::as_str)
        .unwrap_or(interpreter);

    let mut out = json!({
        "import_check": "python_function",
        "interpreter": resolved_interpreter,
        "venv_populated": in_venv && package_count > 0,
        "import_ok": import_ok,
    });
    if let Some(err) = obj.get("import_error").and_then(Value::as_str) {
        out["import_error"] = Value::String(err.to_string());
    }
    if let Some(has_exec) = obj.get("has_execute").and_then(Value::as_bool) {
        out["has_execute"] = Value::Bool(has_exec);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolation::{IsolationProjectAuthority, IsolationRuntime};

    /// The absolute path of `python3` on `PATH`, as a plan's resolved
    /// interpreter is: isolation runs no bare command name.
    fn python3() -> Option<String> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|dir| dir.join("python3"))
            .find(|candidate| candidate.is_file())
            .filter(|candidate| {
                std::process::Command::new(candidate)
                    .arg("--version")
                    .output()
                    .is_ok_and(|output| output.status.success())
            })
            .map(|candidate| candidate.to_string_lossy().into_owned())
    }

    fn probe_args(
        tool: &std::path::Path,
        runtime_lib: &std::path::Path,
        project: &std::path::Path,
    ) -> Vec<String> {
        vec![
            "-I".into(),
            "-u".into(),
            "-c".into(),
            IMPORT_PROBE.to_string(),
            tool.to_string_lossy().into_owned(),
            runtime_lib.to_string_lossy().into_owned(),
            project.to_string_lossy().into_owned(),
        ]
    }

    fn plant(root: &std::path::Path, body: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let tool = root.join(".ryeos/tools/arc/play.py");
        std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
        std::fs::write(&tool, body).unwrap();
        let lib = root.join("runtime/lib");
        std::fs::create_dir_all(&lib).unwrap();
        (tool, lib)
    }

    fn run_probe_disabled(
        interpreter: &str,
        args: Vec<String>,
        cwd: Option<String>,
        envs: Vec<(String, String)>,
        project: &std::path::Path,
    ) -> Value {
        let isolation = IsolationRuntime::disabled_for_authoring();
        run_probe(
            interpreter,
            args,
            cwd,
            envs,
            &isolation,
            IsolationLaunchContext {
                immutable_project: None,
                workspace_view: None,
                project_path: project,
                project_authority: IsolationProjectAuthority::ReadOnly,
                filesystem_authority_ceiling:
                    crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                network_authority_ceiling:
                    crate::isolation::IsolationNetworkAuthorityCeiling::NodePolicy,
                live_access: None,
                state_root: None,
                bundle_state_home: None,
                checkpoint_dir: None,
                checkpoint_authority: None,
                daemon_socket_path: None,
                captured_callback_socket: false,
                bundle_roots: &[],
                verified_code: &[],
                verified_command: None,
                external_read_only_mounts: &[],
                writable_runtime_view_mounts: &[],
                producer_prepared_mounts: &[],
                target_channels: &[],
                target_sealed_payloads: &[],
                item_ref: "tool:test",
                thread_id: "env-probe-test",
                verbatim_env_names: &[],
            },
        )
    }

    #[test]
    fn probe_names_missing_module() {
        let Some(py) = python3() else { return };
        let tmp = tempfile::tempdir().unwrap();
        let (tool, lib) = plant(
            tmp.path(),
            "import definitely_not_a_real_module_xyz\ndef execute(p, pr):\n    return {}\n",
        );
        let out = run_probe_disabled(
            &py,
            probe_args(&tool, &lib, tmp.path()),
            None,
            vec![],
            tmp.path(),
        );
        assert_eq!(out["import_check"], "python_function");
        assert_eq!(out["import_ok"], false, "{out}");
        let err = out["import_error"].as_str().unwrap_or("");
        assert!(err.contains("ModuleNotFoundError"), "{err}");
        assert!(err.contains("definitely_not_a_real_module_xyz"), "{err}");
    }

    #[test]
    fn probe_succeeds_and_detects_execute() {
        let Some(py) = python3() else { return };
        let tmp = tempfile::tempdir().unwrap();
        let (tool, lib) = plant(
            tmp.path(),
            "import os\ndef execute(p, pr):\n    return {}\n",
        );
        let out = run_probe_disabled(
            &py,
            probe_args(&tool, &lib, tmp.path()),
            None,
            vec![],
            tmp.path(),
        );
        assert_eq!(out["import_ok"], true, "{out}");
        assert_eq!(out["has_execute"], true, "{out}");
    }

    #[test]
    fn probe_isolates_tool_stdout_noise() {
        let Some(py) = python3() else { return };
        let tmp = tempfile::tempdir().unwrap();
        let (tool, lib) = plant(
            tmp.path(),
            "print('noise')\nimport sys; sys.stdout.write('more')\ndef execute(p, pr):\n    return {}\n",
        );
        let out = run_probe_disabled(
            &py,
            probe_args(&tool, &lib, tmp.path()),
            None,
            vec![],
            tmp.path(),
        );
        assert_eq!(out["import_ok"], true, "noise corrupted result: {out}");
    }

    #[test]
    fn probe_does_not_call_execute() {
        let Some(py) = python3() else { return };
        let tmp = tempfile::tempdir().unwrap();
        let (tool, lib) = plant(
            tmp.path(),
            "def execute(p, pr):\n    raise RuntimeError('must not run')\n",
        );
        let out = run_probe_disabled(
            &py,
            probe_args(&tool, &lib, tmp.path()),
            None,
            vec![],
            tmp.path(),
        );
        assert_eq!(out["import_ok"], true, "{out}");
        assert!(out.get("import_error").is_none(), "{out}");
    }
}
