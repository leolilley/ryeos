use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeEnvSource {
    EnginePlan,
    RuntimeDescriptor,
    RuntimeInterpreter,
    RuntimePathMutation,
}

/// Typed bag of `DecorateSpec`-phase outputs. Each field is `Option`
/// so absence ⇒ "preserve current default". Future decorate handlers
/// add siblings here without breaking the top-level spec shape.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionDecorations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_async: Option<NativeAsyncSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_resume: Option<NativeResumeSpec>,
    /// Stop policy for a subprocess that declares no `native_async` block,
    /// resolved at compile time from the signed execution config
    /// (`cancellation_mode` / `cancellation_grace_secs`). A `native_async`
    /// declaration owns the policy instead, so the two are never both set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_mode: Option<CancellationMode>,
    /// Which chain element supplied a `realization:<id>/<path>` command.
    /// Present only when the compiled command is such a reference; it names
    /// the one owner whose declarations the daemon may resolve it in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realization_command_owner: Option<RealizationCommandOwner>,
    /// Present when the compiled interpreter is a runtime's `slot`
    /// interpreter. Until the launch's standing record picks an arm the
    /// command is the pinned arm's symbolic realization command, so a plan that
    /// is never selected can only fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_interpreter: Option<SlotInterpreterPlan>,
}

/// Which arm of a `slot` interpreter a launch runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotArm {
    /// The slot's pinned realization member.
    Pinned,
    /// The host `local_binary` interpreter.
    Host,
}

/// The host arm of a slot interpreter, resolved when the plan was compiled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resolution", rename_all = "snake_case", deny_unknown_fields)]
pub enum SlotHostArm {
    Resolved {
        command: String,
        /// The environment variable the resolved interpreter is exported
        /// under, when the arm declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        var: Option<String>,
    },
    /// No host interpreter was found. Only refused if the host arm is chosen.
    NotFound { binary: String },
}

/// Both resolved arms of a runtime's `slot` interpreter and the slot they
/// serve. The arm is chosen later, only from the launch's standing record for
/// (`runtime_ref`, `slot_id`); `selected` is empty until then. Choosing the
/// pinned arm drops the host arm so nothing derived from the host environment
/// stays in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotInterpreterPlan {
    pub slot_id: String,
    pub runtime_ref: String,
    pub pinned_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<SlotHostArm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<SlotArm>,
}

/// The declaring owner of a `realization:<id>/<path>` command.
///
/// `Root` is the launched item itself; its declarations come from the
/// resolved root. `Runtime` is a non-root executor-chain element (a wrapper or
/// shared runtime). It carries its source identity and only its authored
/// external-content fields, so the daemon can judge its declaring authority
/// and derive its declarations without resolving the runtime a second time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "owner", rename_all = "snake_case", deny_unknown_fields)]
pub enum RealizationCommandOwner {
    Root,
    Runtime {
        /// Position in the compiled chain (the root is index 0).
        chain_index: usize,
        resolved_ref: String,
        source_root: crate::contracts::ItemSourceRoot,
        source_space: crate::contracts::ItemSpace,
        /// The runtime's `external_content` / `external_product_slots` as
        /// authored (an empty object when it authored neither); no other
        /// field of the runtime item.
        authored: Value,
    },
}

impl ExecutionDecorations {
    /// The stop policy this subprocess was compiled with: the `native_async`
    /// declaration, else the execution-config policy.
    pub fn stop_policy(&self) -> Option<CancellationMode> {
        self.native_async
            .as_ref()
            .map(|declared| declared.cancellation_mode)
            .or(self.cancellation_mode)
    }
}

/// Resume policy declared by the `native_resume` runtime handler.
/// Presence in the spec ⇒ the tool is replay-aware: the daemon will
/// allocate a per-thread checkpoint dir, inject `RYEOS_CHECKPOINT_DIR`
/// at spawn time, and on daemon restart attempt automatic resume up
/// to `max_auto_resume_attempts` times before marking the thread
/// failed. The tool is responsible for writing checkpoints into the
/// supplied directory and for being idempotent / replay-safe on
/// startup (`RYEOS_RESUME=1` is injected on resume spawns).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeResumeSpec {
    /// Hint to the tool for how often to checkpoint. Engine and daemon
    /// do not enforce this — purely advisory.
    pub checkpoint_interval_secs: u64,
    /// Hard ceiling on automatic resume attempts after daemon restart.
    /// `1` (default) = single retry. `0` = never auto-resume (still
    /// declares replay-awareness for manual resume tooling).
    pub max_auto_resume_attempts: u32,
}

impl Default for NativeResumeSpec {
    fn default() -> Self {
        Self {
            checkpoint_interval_secs: 30,
            max_auto_resume_attempts: 1,
        }
    }
}

impl NativeResumeSpec {
    /// Parse a `native_resume` declaration from its YAML/JSON value. Shared by
    /// the engine `native_resume` runtime handler (chain-element specs) and the
    /// runtime-registry `RuntimeYaml`, so both accept the identical shapes:
    ///   * `true` ⇒ defaults;
    ///   * an object ⇒ the rich form (each field defaults individually);
    ///   * `false` ⇒ rejected — omit the block to disable.
    ///
    /// Returns a plain `String` reason on error so each caller can wrap it in
    /// its own error type (engine `InvalidRuntimeConfig`, serde, …).
    pub fn parse_declaration(value: &Value) -> Result<Self, String> {
        match value {
            Value::Bool(true) => Ok(Self::default()),
            Value::Bool(false) => Err(
                "`native_resume: false` is not supported — omit the block to disable".to_string(),
            ),
            other => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RichForm {
                    #[serde(default = "default_checkpoint_interval_secs")]
                    checkpoint_interval_secs: u64,
                    #[serde(default = "default_max_auto_resume_attempts")]
                    max_auto_resume_attempts: u32,
                }
                let rich: RichForm = serde_json::from_value(other.clone())
                    .map_err(|e| format!("invalid native_resume block: {e}"))?;
                Ok(Self {
                    checkpoint_interval_secs: rich.checkpoint_interval_secs,
                    max_auto_resume_attempts: rich.max_auto_resume_attempts,
                })
            }
        }
    }
}

fn default_checkpoint_interval_secs() -> u64 {
    NativeResumeSpec::default().checkpoint_interval_secs
}

fn default_max_auto_resume_attempts() -> u32 {
    NativeResumeSpec::default().max_auto_resume_attempts
}

/// Cancellation + streaming policy declared by the `native_async`
/// runtime handler. Presence in the spec ⇒ this tool drives its own
/// event stream (the runner injects `RYEOS_NATIVE_ASYNC=1`) and the
/// daemon cancellation routes through `cancellation_mode`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeAsyncSpec {
    pub cancellation_mode: CancellationMode,
}

/// How the runner terminates the subprocess on cancellation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CancellationMode {
    /// SIGKILL the process group immediately.
    Hard,
    /// SIGTERM, wait `grace_secs`, then SIGKILL.
    Graceful { grace_secs: u64 },
}

/// Grace used when no execution-config layer supplies
/// `cancellation_grace_secs`. The shipped core execution config sets the same
/// value explicitly.
pub const DEFAULT_CANCELLATION_GRACE_SECS: u64 = 5;

impl Default for CancellationMode {
    fn default() -> Self {
        CancellationMode::Graceful {
            grace_secs: DEFAULT_CANCELLATION_GRACE_SECS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_decoration_defaults_are_stable() {
        assert_eq!(NativeResumeSpec::default().checkpoint_interval_secs, 30);
        assert_eq!(NativeResumeSpec::default().max_auto_resume_attempts, 1);
        assert_eq!(
            CancellationMode::default(),
            CancellationMode::Graceful { grace_secs: 5 }
        );
        assert_eq!(
            serde_json::to_value(ExecutionDecorations::default()).unwrap(),
            serde_json::json!({})
        );
        assert_eq!(
            serde_json::to_value(RuntimeEnvSource::RuntimePathMutation).unwrap(),
            serde_json::json!("runtime_path_mutation")
        );
    }

    /// A plan recorded before the realization-owner and slot-interpreter
    /// fields existed has neither key, deserializes unchanged, and encodes back
    /// to the same bytes, so its plan hash does not move.
    #[test]
    fn an_old_shape_decoration_round_trips_to_the_same_bytes() {
        let old = ExecutionDecorations {
            cancellation_mode: Some(CancellationMode::Graceful { grace_secs: 7 }),
            ..ExecutionDecorations::default()
        };
        let encoded = serde_json::to_value(&old).unwrap();
        let object = encoded.as_object().unwrap();
        assert!(!object.contains_key("realization_command_owner"));
        assert!(!object.contains_key("slot_interpreter"));
        let decoded: ExecutionDecorations = serde_json::from_value(encoded.clone()).unwrap();
        assert!(decoded.realization_command_owner.is_none());
        assert!(decoded.slot_interpreter.is_none());
        assert_eq!(
            serde_json::to_vec(&serde_json::to_value(&decoded).unwrap()).unwrap(),
            serde_json::to_vec(&encoded).unwrap()
        );
    }

    #[test]
    fn native_resume_declaration_error_semantics_are_stable() {
        assert_eq!(
            NativeResumeSpec::parse_declaration(&Value::Bool(false)).unwrap_err(),
            "`native_resume: false` is not supported — omit the block to disable"
        );
        assert!(
            NativeResumeSpec::parse_declaration(&serde_json::json!({ "unknown": true }))
                .unwrap_err()
                .starts_with("invalid native_resume block:")
        );
    }
}
