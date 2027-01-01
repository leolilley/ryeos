use std::collections::HashMap;

use ryeos_directive_definition::{ContinuationConfig, OutputSpec, ReturnNudge};
use ryeos_provider_contract::{Part, Role, ToolResultStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provider-facing lifecycle tool intercepted by the directive runtime.
///
/// This is not a dispatchable ryeos item. Keep its wire name centralized so
/// tool exposure, lifecycle detection, event recording, and replay cannot
/// silently diverge.
pub(crate) const DIRECTIVE_RETURN_TOOL: &str = "directive_return";
/// The built-in read-only tool that reports the run deadline's clock. The
/// runner answers it in process; it never reaches the daemon.
pub(crate) const TIME_LEFT_TOOL: &str = "time_left";
/// The built-in tool that keeps the model's plan. Present only when the
/// directive's signed header declares `plan`; answered in process.
pub(crate) const PLAN_TOOL: &str = "plan";
/// The built-in tool that starts a delegate run. Present only when the
/// directive's signed header declares `delegates`.
pub(crate) const DELEGATE_TOOL: &str = "delegate";
/// The built-in tool that asks a person a question and waits for the answer.
/// Present only when the run holds the capability to ask.
pub(crate) const ASK_USER_TOOL: &str = "ask_user";
/// The built-in tool that reads a delegate run's state. Present only when the
/// directive's signed header declares `delegates`.
pub(crate) const DELEGATE_STATUS_TOOL: &str = "delegate_status";

/// Directive-runtime continuation *behavior* config from
/// `ryeos-runtime/continuation`, as `ryeos-runtime/execution` is: launch
/// preparation merges it over bundle, project and node config, clamps its
/// ceiling fields under the bundle-and-node value, and seals the result into
/// the launch's runtime data. Absent fields take the defaults below, the one
/// canonical place for these values.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContinuationRuntimeConfig {
    /// Kind-schema metadata header round-trip (parity with other typed configs).
    #[serde(default)]
    pub category: Option<String>,
    /// Fraction of the model context window at which the continuation boundary
    /// is reached.
    #[serde(default = "default_context_threshold_ratio")]
    pub context_threshold_ratio: f64,
    /// Default recent turns carried into a self-continue successor.
    #[serde(default = "default_carry_turns")]
    pub carry_turns_default: u32,
    /// Upper bound a directive's declared `carry_turns` is clamped to.
    #[serde(default = "default_carry_turns_cap")]
    pub carry_turns_cap: u32,
    /// Estimated tokens a successor's starting conversation (pinned inputs plus
    /// recent turns) should fit. Pinned inputs over this budget are carried
    /// alone; pinned inputs over the continuation threshold are refused.
    #[serde(default = "default_successor_start_tokens")]
    pub successor_start_tokens: u64,
    /// When and how a conversation is compacted before it outgrows the window.
    #[serde(default)]
    pub compaction: CompactionConfig,
    /// Most continuation predecessors a chain may have; reaching it fails the
    /// run with `continuation_chain_limit` instead of continuing. The daemon
    /// keeps a higher backstop of its own.
    #[serde(default = "default_chain_depth_limit")]
    pub chain_depth_limit: u32,
}

fn default_chain_depth_limit() -> u32 {
    12
}

/// What a compaction's summary is, as a mechanical switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SummaryMode {
    /// A bounded model call writes the summary.
    Model,
    /// The summary is a fixed note naming how much was removed.
    None,
}

/// What a context-pressure crossing does when no hook says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionOnPressure {
    /// Compact at the trigger.
    Compact,
    /// Only a hook's `compact` action starts a compaction.
    Observe,
}

/// The summary call of a compaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryConfig {
    #[serde(default = "default_summary_mode")]
    pub mode: SummaryMode,
    /// The system text the summary call is given.
    #[serde(default = "default_summary_instruction")]
    pub instruction: String,
    /// Output cap of the summary call, in tokens.
    #[serde(default = "default_summary_max_output_tokens")]
    pub max_output_tokens: u64,
    /// The share of the model window the summary call's input may fill. The
    /// oldest part beyond it is left out of the call and the rendering says so.
    #[serde(default = "default_summary_input_ratio")]
    pub input_ratio: f64,
}

impl Default for SummaryConfig {
    fn default() -> Self {
        Self {
            mode: default_summary_mode(),
            instruction: default_summary_instruction(),
            max_output_tokens: default_summary_max_output_tokens(),
            input_ratio: default_summary_input_ratio(),
        }
    }
}

fn default_summary_mode() -> SummaryMode {
    SummaryMode::Model
}
fn default_summary_instruction() -> String {
    "Summarize the conversation below so work can continue from the summary alone. Keep the \
     decisions made, facts found, files and identifiers named, work done and work still open. \
     Answer with the summary only."
        .to_string()
}
fn default_summary_max_output_tokens() -> u64 {
    2_000
}
fn default_summary_input_ratio() -> f64 {
    0.6
}

/// The compaction policy: signed data, with the defaults below. A node turns
/// it on by setting `enabled`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Share of the model window at which live context starts a compaction.
    #[serde(default = "default_compaction_trigger_ratio")]
    pub trigger_ratio: f64,
    /// Newest assistant turns a compaction keeps whole.
    #[serde(default = "default_compaction_keep_turns")]
    pub keep_turns: u32,
    /// Turns that must settle after a compaction before the next one.
    #[serde(default = "default_compaction_min_turns_between")]
    pub min_turns_between: u32,
    /// A compaction that shrinks the conversation by less than this share is
    /// recorded as ineffective.
    #[serde(default = "default_compaction_min_reduction_ratio")]
    pub min_reduction_ratio: f64,
    #[serde(default = "default_compaction_on_pressure")]
    pub on_pressure: CompactionOnPressure,
    /// Rejection codes a compaction answers. The runtime does not know what
    /// any code means; the provider entry's rejection rows name them.
    #[serde(default = "default_compaction_overflow_codes")]
    pub overflow_codes: Vec<String>,
    /// Most overflow recoveries one chain may spend.
    #[serde(default = "default_compaction_max_overflow_recoveries")]
    pub max_overflow_recoveries_per_chain: u32,
    #[serde(default)]
    pub summary: SummaryConfig,
    #[serde(default)]
    pub clip: ClipConfig,
}

/// Whether a compaction clips the older tool results of the turns it keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipMode {
    Clip,
    Keep,
}

/// Clipping of the kept turns' older tool results (see `ClipRule`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipConfig {
    #[serde(default = "default_clip_mode")]
    pub tool_results: ClipMode,
    #[serde(default = "default_clip_over_bytes")]
    pub over_bytes: u64,
    #[serde(default = "default_clip_part_bytes")]
    pub head_bytes: u64,
    #[serde(default = "default_clip_part_bytes")]
    pub tail_bytes: u64,
    /// Newest tool results left whole.
    #[serde(default = "default_clip_keep_recent")]
    pub keep_recent: u32,
}

impl Default for ClipConfig {
    fn default() -> Self {
        Self {
            tool_results: default_clip_mode(),
            over_bytes: default_clip_over_bytes(),
            head_bytes: default_clip_part_bytes(),
            tail_bytes: default_clip_part_bytes(),
            keep_recent: default_clip_keep_recent(),
        }
    }
}

fn default_clip_mode() -> ClipMode {
    ClipMode::Clip
}
fn default_clip_over_bytes() -> u64 {
    8 * 1024
}
fn default_clip_part_bytes() -> u64 {
    2 * 1024
}
fn default_clip_keep_recent() -> u32 {
    4
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trigger_ratio: default_compaction_trigger_ratio(),
            keep_turns: default_compaction_keep_turns(),
            min_turns_between: default_compaction_min_turns_between(),
            min_reduction_ratio: default_compaction_min_reduction_ratio(),
            on_pressure: default_compaction_on_pressure(),
            overflow_codes: default_compaction_overflow_codes(),
            max_overflow_recoveries_per_chain: default_compaction_max_overflow_recoveries(),
            summary: SummaryConfig::default(),
            clip: ClipConfig::default(),
        }
    }
}

impl CompactionConfig {
    /// Refuse values that cannot work: ratios outside their range, no kept
    /// turns, no overflow codes while the policy is on.
    pub fn validate(&self) -> Result<(), String> {
        let ratio = |name: &str, value: f64, low_open: bool| -> Result<(), String> {
            let ok = value.is_finite()
                && value <= 1.0
                && if low_open { value > 0.0 } else { value >= 0.0 };
            ok.then_some(())
                .ok_or_else(|| format!("compaction.{name} {value} is outside its range"))
        };
        ratio("trigger_ratio", self.trigger_ratio, true)?;
        ratio("summary.input_ratio", self.summary.input_ratio, true)?;
        if !(self.min_reduction_ratio.is_finite() && (0.0..1.0).contains(&self.min_reduction_ratio))
        {
            return Err(format!(
                "compaction.min_reduction_ratio {} is outside [0, 1)",
                self.min_reduction_ratio
            ));
        }
        if self.keep_turns == 0 {
            return Err("compaction.keep_turns must be at least 1".to_string());
        }
        if self.summary.max_output_tokens == 0 {
            return Err("compaction.summary.max_output_tokens must be at least 1".to_string());
        }
        if self.enabled && self.overflow_codes.is_empty() {
            return Err(
                "compaction.overflow_codes may not be empty while compaction is enabled"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn default_compaction_trigger_ratio() -> f64 {
    0.70
}
fn default_compaction_keep_turns() -> u32 {
    6
}
fn default_compaction_min_turns_between() -> u32 {
    4
}
fn default_compaction_min_reduction_ratio() -> f64 {
    0.25
}
fn default_compaction_on_pressure() -> CompactionOnPressure {
    CompactionOnPressure::Compact
}
fn default_compaction_overflow_codes() -> Vec<String> {
    vec!["provider_context_length_exceeded".to_string()]
}
fn default_compaction_max_overflow_recoveries() -> u32 {
    2
}

fn default_context_threshold_ratio() -> f64 {
    0.9
}
fn default_carry_turns() -> u32 {
    8
}
fn default_carry_turns_cap() -> u32 {
    32
}
fn default_successor_start_tokens() -> u64 {
    crate::resume::DEFAULT_SUCCESSOR_START_TOKENS
}

impl Default for ContinuationRuntimeConfig {
    fn default() -> Self {
        Self {
            category: None,
            context_threshold_ratio: default_context_threshold_ratio(),
            carry_turns_default: default_carry_turns(),
            carry_turns_cap: default_carry_turns_cap(),
            successor_start_tokens: default_successor_start_tokens(),
            compaction: CompactionConfig::default(),
            chain_depth_limit: default_chain_depth_limit(),
        }
    }
}

impl ContinuationRuntimeConfig {
    /// Resolve a directive's declared `carry_turns`: fall back to the configured
    /// default, then clamp to the configured cap.
    pub fn resolve_carry_turns(&self, declared: Option<u32>) -> u32 {
        declared
            .unwrap_or(self.carry_turns_default)
            .min(self.carry_turns_cap)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchema {
    pub name: String,
    pub item_id: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub input_schema: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConfig {
    /// Kind-schema metadata header (e.g. `"ryeos-runtime"`) surfaced so
    /// `deny_unknown_fields` keeps holding the line. Not consumed by
    /// the runtime.
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default = "default_retry_status_codes")]
    pub retry_status_codes: Vec<u16>,
    #[serde(default)]
    pub never_retry: Vec<String>,
    #[serde(default = "default_backoff_base_ms")]
    pub backoff_base_ms: u64,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    /// Provider-native output-token ceiling requested for a single model turn.
    /// Providers apply their own tokenizer; ryeos does not treat final usage
    /// metadata as evidence that locally streamed output crossed this value.
    /// `0` disables the runtime ceiling while preserving any limit authored in
    /// the provider's signed request template/body defaults.
    #[serde(default = "default_max_provider_output_tokens_per_turn")]
    pub max_provider_output_tokens_per_turn: u64,
    /// Exact UTF-8 byte backstop for semantic output accepted from one provider
    /// stream (text, emitted reasoning, and tool arguments). This is an
    /// independent limit, not a token-to-byte conversion. `0` disables it.
    #[serde(default = "default_max_stream_output_bytes_per_turn")]
    pub max_stream_output_bytes_per_turn: u64,
    /// Maximum bytes buffered for one logical SSE event before its delimiter.
    /// This is a framing/memory-safety bound, not generated-output accounting.
    /// `0` disables the framing bound.
    #[serde(default = "default_max_provider_stream_frame_bytes")]
    pub max_provider_stream_frame_bytes: u64,
    #[serde(default)]
    pub tool_preload: bool,
    /// Maximum tool calls from ONE assistant message dispatched concurrently.
    /// Independent calls run through a bounded window; results fold back in
    /// call order, so the provider transcript is identical to a serial run,
    /// while the braid records the real shape: all of a batch's
    /// `tool_call_start` intents first, then results — consumers pair by
    /// `call_id`, never by adjacency. `1` serializes dispatch through the
    /// same path. Batches carrying `directive_return` always run serially.
    ///
    /// Range 1..=16. Each in-flight dispatch holds one dedicated daemon UDS
    /// connection for the child's whole duration against the node-wide
    /// connection budget (`MAX_UDS_CONNECTIONS`); raise this only with that
    /// budget and the fleet's concurrent directive count in mind.
    #[serde(default = "default_tool_concurrency")]
    pub tool_concurrency: u32,
    /// The most dispatches the observing hook events (`before_tool`,
    /// `after_tool`, `turn_incomplete`, `idle`) may make in one provider turn.
    /// Past it the turn's remaining observations are skipped and warned about
    /// once; the run is not affected. Range 1..=1024. Each dispatch's cost
    /// counts against the run's limits like any hook's.
    #[serde(default = "default_observing_hooks_per_turn")]
    pub observing_hooks_per_turn: u32,
    /// Upper bound, in milliseconds, on the delay before any provider retry.
    /// The delay is `backoff_base_ms * 2^attempt`, capped here.
    #[serde(default = "default_backoff_max_ms")]
    pub backoff_max_ms: u64,
    /// Longest wait, in milliseconds, the runtime will honour when a retryable
    /// provider response carries `Retry-After`. The delay is then the larger of
    /// the backoff and the provider's ask; an ask above this value is not
    /// waited out and the run fails with `provider_retry_after_exceeds_cap`.
    /// `0` ignores the header. Must be `0` or at least `backoff_base_ms`.
    #[serde(default = "default_retry_after_max_ms")]
    pub retry_after_max_ms: u64,
    /// Retry policy for provider failures that leave it unknown whether the
    /// provider acted (timeout, send failure after the connection, a stream
    /// cut after content began). Absent means such outcomes are never retried.
    /// Even when present, a retry also needs the directive's
    /// `provider_contact: repeatable` declaration on a remote provider route;
    /// launch preparation seals the resulting ceiling and the daemon enforces
    /// it. `max_retries` counts the first retries of a turn that may follow an
    /// unknown outcome and shares the early attempts with `retries`.
    #[serde(default)]
    pub unknown_outcome_retry: Option<ryeos_directive_definition::UnknownOutcomeRetryPolicy>,
    /// Recovery when the provider ends a turn at its output limit. Absent, or
    /// `max_consecutive: 0`, fails the thread as before. When enabled, the turn
    /// is recorded with `finish: "length"` and, if it carried no tool calls, a
    /// harness input carrying `message` starts the next turn.
    #[serde(default)]
    pub on_output_limit: Option<OutputLimitPolicy>,
    /// Execution-owned provider-attempt accounting policy. Wire parsing stays
    /// in the signed provider schema; budget/failure behavior belongs here.
    #[serde(default)]
    pub accounting: AttemptAccountingConfig,
    /// Limits on the images tools return, in addition to the node's attachment
    /// policy and the model's own limits.
    #[serde(default)]
    pub tool_images: ToolImagesConfig,
    /// How an oversize tool result is shown to the model and stored.
    #[serde(default)]
    pub tool_output: ToolOutputConfig,
    /// Detection of a run that repeats itself or stops making progress.
    #[serde(default)]
    pub loop_guards: LoopGuardsConfig,
}

/// Signed thresholds for the loop and stall detectors. A finding first warns
/// the model with a durable harness input; the same finding still present
/// `grace_turns` turns later stops the run with the typed failure
/// `loop_detected`. `enabled: false` turns every detector off explicitly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoopGuardsConfig {
    #[serde(default = "default_loop_guards_enabled")]
    pub enabled: bool,
    /// Turns a repetition is counted over.
    #[serde(default = "default_loop_window_turns")]
    pub window_turns: u32,
    /// The same call with the same result this many times in the window.
    #[serde(default = "default_loop_repeat_threshold")]
    pub repeat_threshold: u32,
    /// An alternation of calls repeated this many full cycles with nothing new.
    #[serde(default = "default_loop_pingpong_cycles")]
    pub pingpong_cycles: u32,
    /// Longest alternation period looked for, in turns.
    #[serde(default = "default_loop_pingpong_max_period")]
    pub pingpong_max_period: u32,
    /// Consecutive turns whose results and text were all seen before.
    #[serde(default = "default_loop_no_progress_turns")]
    pub no_progress_turns: u32,
    /// Consecutive turns with neither a tool call nor text.
    #[serde(default = "default_loop_idle_turns")]
    pub idle_turns: u32,
    /// Turns between a warning and the stop for the same finding.
    #[serde(default = "default_loop_grace_turns")]
    pub grace_turns: u32,
}

fn default_loop_guards_enabled() -> bool {
    true
}

fn default_loop_window_turns() -> u32 {
    16
}

fn default_loop_repeat_threshold() -> u32 {
    5
}

fn default_loop_pingpong_cycles() -> u32 {
    4
}

fn default_loop_pingpong_max_period() -> u32 {
    4
}

fn default_loop_no_progress_turns() -> u32 {
    8
}

fn default_loop_idle_turns() -> u32 {
    3
}

fn default_loop_grace_turns() -> u32 {
    2
}

impl Default for LoopGuardsConfig {
    fn default() -> Self {
        Self {
            enabled: default_loop_guards_enabled(),
            window_turns: default_loop_window_turns(),
            repeat_threshold: default_loop_repeat_threshold(),
            pingpong_cycles: default_loop_pingpong_cycles(),
            pingpong_max_period: default_loop_pingpong_max_period(),
            no_progress_turns: default_loop_no_progress_turns(),
            idle_turns: default_loop_idle_turns(),
            grace_turns: default_loop_grace_turns(),
        }
    }
}

impl LoopGuardsConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.window_turns == 0
            || self.repeat_threshold < 2
            || self.pingpong_cycles < 2
            || self.pingpong_max_period < 2
            || self.no_progress_turns == 0
            || self.idle_turns == 0
            || self.grace_turns == 0
        {
            anyhow::bail!(
                "execution.loop_guards thresholds must be positive, repeat_threshold and pingpong_cycles at least 2, pingpong_max_period at least 2; set `enabled: false` to turn the detectors off"
            );
        }
        if self.repeat_threshold > self.window_turns {
            anyhow::bail!(
                "execution.loop_guards repeat_threshold exceeds window_turns, so a repetition could never be seen"
            );
        }
        let longest = u64::from(self.pingpong_cycles) * u64::from(self.pingpong_max_period);
        if longest > u64::from(self.window_turns) {
            anyhow::bail!(
                "execution.loop_guards pingpong_cycles x pingpong_max_period exceeds window_turns, so the longest alternation could never be seen"
            );
        }
        let carry = crate::loop_guards::carry_len(self);
        if carry > ryeos_runtime::GuardCarry::MAX_DIGESTS {
            anyhow::bail!(
                "execution.loop_guards need {carry} turns of history (the longest of window_turns, no_progress_turns + 1, pingpong_cycles x pingpong_max_period, repeat_threshold and idle_turns, plus grace_turns), over the {} a compaction record can carry; lower window_turns or grace_turns",
                ryeos_runtime::GuardCarry::MAX_DIGESTS
            );
        }
        Ok(())
    }
}

/// Signed thresholds for oversize tool results. A result longer than
/// `spill_threshold_bytes` is stored whole beside its event and the model sees
/// a head-and-tail preview that says it is partial. When the node cannot store
/// it, the result is cut at `hard_cut_bytes` instead and the record names why.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolOutputConfig {
    #[serde(default = "default_tool_spill_threshold_bytes")]
    pub spill_threshold_bytes: u64,
    #[serde(default = "default_tool_preview_head_bytes")]
    pub preview_head_bytes: u64,
    #[serde(default = "default_tool_preview_tail_bytes")]
    pub preview_tail_bytes: u64,
    /// Most bytes of one result stored; keep it within the node's
    /// `thread_attachments` per-attachment limit, which refuses a larger one.
    #[serde(default = "default_tool_spill_stored_bytes")]
    pub max_stored_bytes: u64,
    /// The cut applied when a result is not stored.
    #[serde(default = "default_tool_hard_cut_bytes")]
    pub hard_cut_bytes: u64,
}

fn default_tool_spill_threshold_bytes() -> u64 {
    64 * 1024
}

fn default_tool_preview_head_bytes() -> u64 {
    24 * 1024
}

fn default_tool_preview_tail_bytes() -> u64 {
    8 * 1024
}

fn default_tool_spill_stored_bytes() -> u64 {
    4 * 1024 * 1024
}

fn default_tool_hard_cut_bytes() -> u64 {
    100 * 1024
}

impl Default for ToolOutputConfig {
    fn default() -> Self {
        Self {
            spill_threshold_bytes: default_tool_spill_threshold_bytes(),
            preview_head_bytes: default_tool_preview_head_bytes(),
            preview_tail_bytes: default_tool_preview_tail_bytes(),
            max_stored_bytes: default_tool_spill_stored_bytes(),
            hard_cut_bytes: default_tool_hard_cut_bytes(),
        }
    }
}

impl ToolOutputConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.spill_threshold_bytes == 0
            || self.preview_head_bytes == 0
            || self.preview_tail_bytes == 0
            || self.max_stored_bytes == 0
            || self.hard_cut_bytes == 0
        {
            anyhow::bail!("execution.tool_output limits must all be positive");
        }
        if self.preview_head_bytes + self.preview_tail_bytes >= self.spill_threshold_bytes {
            anyhow::bail!(
                "execution.tool_output preview_head_bytes + preview_tail_bytes must be below spill_threshold_bytes, or the preview would not be smaller than the result it replaces"
            );
        }
        if self.max_stored_bytes < self.spill_threshold_bytes {
            anyhow::bail!(
                "execution.tool_output max_stored_bytes must be at least spill_threshold_bytes"
            );
        }
        Ok(())
    }
}

/// Signed ceilings on the images a run's tools may return. The per-run
/// counters are restored from the record on resume.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolImagesConfig {
    /// Most bytes one image may hold; keep it within the node's
    /// `thread_attachments` limit, which refuses a larger append.
    #[serde(default = "default_tool_image_max_bytes")]
    pub max_bytes_per_image: u64,
    #[serde(default = "default_tool_images_per_result")]
    pub max_images_per_result: u32,
    /// Most image bytes one result may hold, kept under the 4 MiB a tool's
    /// stored result may take once base64 inflates them.
    #[serde(default = "default_tool_image_bytes_per_result")]
    pub max_bytes_per_result: u64,
    #[serde(default = "default_tool_images_per_run")]
    pub max_images_per_run: u32,
    /// Most distinct image bytes a run may store.
    #[serde(default = "default_tool_image_bytes_per_run")]
    pub max_bytes_per_run: u64,
    /// Most pixels on either side of one image, read from its header. A
    /// truncated body is not detectable without decoding, so this bounds what
    /// the header claims, not what the bytes hold.
    #[serde(default = "default_tool_image_dimension")]
    pub max_image_dimension: u32,
}

fn default_tool_image_dimension() -> u32 {
    8000
}

fn default_tool_image_max_bytes() -> u64 {
    2 * 1024 * 1024
}

fn default_tool_images_per_result() -> u32 {
    4
}

/// A subprocess tool's whole result is stored in the thread's result, which
/// holds at most 4 MiB of compact JSON; base64 makes an image a third larger,
/// so 3 MB of image bytes leaves about 190 KB for the text and wrapper.
fn default_tool_image_bytes_per_result() -> u64 {
    3_000_000
}

fn default_tool_images_per_run() -> u32 {
    256
}

fn default_tool_image_bytes_per_run() -> u64 {
    48 * 1024 * 1024
}

impl Default for ToolImagesConfig {
    fn default() -> Self {
        Self {
            max_bytes_per_image: default_tool_image_max_bytes(),
            max_images_per_result: default_tool_images_per_result(),
            max_bytes_per_result: default_tool_image_bytes_per_result(),
            max_images_per_run: default_tool_images_per_run(),
            max_bytes_per_run: default_tool_image_bytes_per_run(),
            max_image_dimension: default_tool_image_dimension(),
        }
    }
}

impl ToolImagesConfig {
    fn validate(&self) -> anyhow::Result<()> {
        if self.max_bytes_per_image == 0
            || self.max_images_per_result == 0
            || self.max_bytes_per_result == 0
            || self.max_images_per_run == 0
            || self.max_bytes_per_run == 0
            || self.max_image_dimension == 0
        {
            anyhow::bail!("execution.tool_images limits must all be positive");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputLimitPolicy {
    /// How many turns in a row may end at the output limit before the thread
    /// fails. `0` disables recovery.
    pub max_consecutive: u32,
    /// The harness input recorded after a turn that ended at the limit with no
    /// tool call.
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AttemptAccountingConfig {
    #[serde(default)]
    pub failure_policy: AccountingFailurePolicy,
    #[serde(default)]
    pub budget_mode: AccountingBudgetMode,
}

impl Default for AttemptAccountingConfig {
    fn default() -> Self {
        Self {
            failure_policy: AccountingFailurePolicy::Auto,
            budget_mode: AccountingBudgetMode::Settled,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountingFailurePolicy {
    #[default]
    Auto,
    Warn,
    FailClosed,
}

/// `Settled` reports post-attempt usage against a threshold; `Hard` requires
/// the daemon reservation ledger and is valid only for routes whose sealed
/// financial authority is `Paid` or `ExplicitlyFree` (checked at runtime
/// start — configuration alone cannot prove ledger eligibility).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountingBudgetMode {
    #[default]
    Settled,
    Hard,
}

fn default_tool_concurrency() -> u32 {
    4
}

fn default_observing_hooks_per_turn() -> u32 {
    64
}

fn default_retries() -> u32 {
    2
}

fn default_retry_status_codes() -> Vec<u16> {
    vec![429, 500, 502, 503, 504, 529]
}

fn default_backoff_max_ms() -> u64 {
    60_000
}

fn default_retry_after_max_ms() -> u64 {
    60_000
}

fn default_backoff_base_ms() -> u64 {
    1000
}

fn default_timeout() -> u64 {
    300
}

fn default_max_provider_output_tokens_per_turn() -> u64 {
    32_768
}

fn default_max_stream_output_bytes_per_turn() -> u64 {
    131_072
}

fn default_max_provider_stream_frame_bytes() -> u64 {
    1_048_576
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            category: None,
            retries: default_retries(),
            retry_status_codes: default_retry_status_codes(),
            never_retry: vec![],
            backoff_base_ms: default_backoff_base_ms(),
            timeout_seconds: default_timeout(),
            max_provider_output_tokens_per_turn: default_max_provider_output_tokens_per_turn(),
            max_stream_output_bytes_per_turn: default_max_stream_output_bytes_per_turn(),
            max_provider_stream_frame_bytes: default_max_provider_stream_frame_bytes(),
            tool_preload: false,
            tool_concurrency: default_tool_concurrency(),
            observing_hooks_per_turn: default_observing_hooks_per_turn(),
            backoff_max_ms: default_backoff_max_ms(),
            retry_after_max_ms: default_retry_after_max_ms(),
            unknown_outcome_retry: None,
            on_output_limit: None,
            accounting: AttemptAccountingConfig::default(),
            tool_images: ToolImagesConfig::default(),
            tool_output: ToolOutputConfig::default(),
            loop_guards: LoopGuardsConfig::default(),
        }
    }
}

impl ExecutionConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.tool_concurrency == 0 || self.tool_concurrency > 16 {
            anyhow::bail!(
                "execution.tool_concurrency must be between 1 and 16, got {}",
                self.tool_concurrency
            );
        }
        if self.observing_hooks_per_turn == 0 || self.observing_hooks_per_turn > 1024 {
            anyhow::bail!(
                "execution.observing_hooks_per_turn must be between 1 and 1024, got {}",
                self.observing_hooks_per_turn
            );
        }
        if self.backoff_max_ms < self.backoff_base_ms {
            anyhow::bail!(
                "execution.backoff_max_ms ({}) must not be below execution.backoff_base_ms ({})",
                self.backoff_max_ms,
                self.backoff_base_ms
            );
        }
        if self.retry_after_max_ms != 0 && self.retry_after_max_ms < self.backoff_base_ms {
            anyhow::bail!(
                "execution.retry_after_max_ms ({}) must be 0 (ignore Retry-After) or at least execution.backoff_base_ms ({})",
                self.retry_after_max_ms,
                self.backoff_base_ms
            );
        }
        if let Some(policy) = &self.on_output_limit
            && (policy.message.trim().is_empty()
                || policy.message.len() > 4096
                || policy.message.chars().any(char::is_control))
        {
            anyhow::bail!(
                "execution.on_output_limit.message must be 1-4096 bytes without control characters"
            );
        }
        if let Some(policy) = &self.unknown_outcome_retry {
            policy.validate()?;
            if policy.max_retries > self.retries {
                anyhow::bail!(
                    "execution.unknown_outcome_retry.max_retries ({}) must not exceed execution.retries ({})",
                    policy.max_retries,
                    self.retries
                );
            }
        }
        self.tool_images.validate()?;
        self.tool_output.validate()?;
        self.loop_guards.validate()?;
        // `budget_mode: hard` is structurally valid configuration; whether the
        // route is ledger-eligible (Paid/ExplicitlyFree sealed authority) is a
        // launch fact and is enforced at runtime start, not here.
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    pub execution: ExecutionConfig,
    /// Whether the sealed program declares a durable effect class
    /// (`recorded` | `sealed`) for its provider boundary. The runtime uses
    /// this only to decide whether to submit records; the daemon re-reads
    /// the declaration from the admitted capsule at publication and is the
    /// authority.
    #[serde(default)]
    pub provider_effects_recorded: bool,
    pub tools: Vec<ToolSchema>,
    /// By tool name, the `config_schema` launch validates that tool's params
    /// against, for each tool whose advertised schema is exactly that one.
    #[serde(default)]
    pub argument_schemas: HashMap<String, Value>,
    pub system_prompt: Option<String>,
    pub user_prompt: String,
    pub context_before: Option<String>,
    pub context_after: Option<String>,
    pub context_positions: HashMap<String, Vec<String>>,
    /// Execution-ready hooks. Source hook definitions are merged and compiled
    /// during bootstrap and never reach the runner.
    #[serde(skip)]
    pub hooks: Vec<ryeos_runtime::CompiledHook>,
    pub outputs: Option<Vec<OutputSpec>>,
    #[serde(default)]
    pub return_nudge: ReturnNudge,
    #[serde(default)]
    pub plan: Option<ryeos_directive_definition::PlanSpec>,
    #[serde(default)]
    pub delegates: Option<ryeos_directive_definition::DelegateSpec>,
    #[serde(default)]
    pub tool_requirement: ryeos_directive_definition::ToolRequirement,
    #[serde(default)]
    pub continuation: ContinuationConfig,
    #[serde(default)]
    pub continuation_runtime: ContinuationRuntimeConfig,
    #[serde(skip)]
    pub risk_policy: Option<crate::harness::RiskPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub id: Option<String>,
    pub name: String,
    pub arguments: Value,
}

/// The in-memory conversation message: the neutral turn, a role and an
/// ordered list of parts.
pub type ProviderMessage = ryeos_provider_contract::Message;

/// The id the runtime gives a tool call whose provider issued none. It is a
/// function of the turn and the call's position, so a replay and a recovery
/// derive the same id the live run used.
pub fn synthesised_call_id(turn: u32, call_index: usize) -> String {
    format!("call_t{turn}_{call_index}")
}

/// Constructors and readers the directive runtime uses on a message.
pub trait ProviderMessageExt: Sized {
    fn system(text: impl Into<String>) -> Self;
    fn user(text: impl Into<String>) -> Self;
    fn assistant_text(text: impl Into<String>) -> Self;
    /// An assistant message: reasoning, text, then the tool calls, in that
    /// order. Every call must carry an id by the time it is recorded.
    #[cfg(test)]
    fn assistant(
        text: Option<String>,
        tool_calls: Vec<ToolCall>,
        reasoning: Option<String>,
    ) -> Self;
    /// A tool message holding the result text of the call named `call_id`.
    #[cfg(test)]
    fn tool_result(call_id: impl Into<String>, text: impl Into<String>) -> Self;
    /// A tool message holding the result text of the call named `call_id`,
    /// with the status the result guard recorded for it.
    fn tool_result_with_status(
        call_id: impl Into<String>,
        text: impl Into<String>,
        status: ToolResultStatus,
    ) -> Self;
    /// The wire role name: `system`, `user`, `assistant` or `tool`.
    fn role(&self) -> &str;
    /// Joined text of the message; for a tool message, of its result. `None`
    /// when there is no text part (an empty text part counts).
    fn text(&self) -> Option<String>;
    /// The text as a JSON string value.
    fn content_value(&self) -> Option<Value>;
    /// The tool calls the message proposes, in order.
    fn calls(&self) -> Vec<ToolCall>;
    fn has_tool_calls(&self) -> bool;
    /// The call id a tool message answers.
    fn tool_call_id(&self) -> Option<&str>;
    /// Joined text of the reasoning parts.
    fn reasoning_text(&self) -> Option<String>;
}

impl ProviderMessageExt for ProviderMessage {
    fn system(text: impl Into<String>) -> Self {
        Self::text(Role::System, text)
    }

    fn user(text: impl Into<String>) -> Self {
        Self::text(Role::User, text)
    }

    fn assistant_text(text: impl Into<String>) -> Self {
        Self::text(Role::Assistant, text)
    }

    #[cfg(test)]
    fn assistant(
        text: Option<String>,
        tool_calls: Vec<ToolCall>,
        reasoning: Option<String>,
    ) -> Self {
        let mut parts = Vec::new();
        if let Some(reasoning) = reasoning {
            parts.push(Part::Reasoning(ryeos_provider_contract::ReasoningPart {
                text: Some(reasoning),
                artefact: None,
            }));
        }
        if let Some(text) = text {
            parts.push(Part::text(text));
        }
        for call in tool_calls {
            parts.push(Part::tool_call(
                call.id.unwrap_or_default(),
                call.name,
                call.arguments,
            ));
        }
        Self::new(Role::Assistant, parts)
    }

    #[cfg(test)]
    fn tool_result(call_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self::tool_result_with_status(call_id, text, ToolResultStatus::Ok)
    }

    fn tool_result_with_status(
        call_id: impl Into<String>,
        text: impl Into<String>,
        status: ToolResultStatus,
    ) -> Self {
        Self::new(
            Role::Tool,
            vec![Part::tool_result(call_id, vec![Part::text(text)], status)],
        )
    }

    fn role(&self) -> &str {
        self.role.as_str()
    }

    fn text(&self) -> Option<String> {
        let mut out: Option<String> = None;
        for part in &self.parts {
            match part {
                Part::Text(text) => out.get_or_insert_with(String::new).push_str(&text.text),
                Part::ToolResult(result) => {
                    for inner in &result.parts {
                        if let Part::Text(text) = inner {
                            out.get_or_insert_with(String::new).push_str(&text.text);
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn content_value(&self) -> Option<Value> {
        self.text().map(Value::String)
    }

    fn calls(&self) -> Vec<ToolCall> {
        self.tool_calls()
            .map(|call| ToolCall {
                id: Some(call.call_id.clone()),
                name: call.name.clone(),
                arguments: call.arguments.clone(),
            })
            .collect()
    }

    fn has_tool_calls(&self) -> bool {
        self.tool_calls().next().is_some()
    }

    fn tool_call_id(&self) -> Option<&str> {
        self.parts.iter().find_map(|part| match part {
            Part::ToolResult(result) => Some(result.call_id.as_str()),
            _ => None,
        })
    }

    fn reasoning_text(&self) -> Option<String> {
        let mut out: Option<String> = None;
        for part in &self.parts {
            if let Part::Reasoning(reasoning) = part
                && let Some(text) = &reasoning.text
            {
                out.get_or_insert_with(String::new).push_str(text);
            }
        }
        out
    }
}

/// A provider answer may not issue one tool call id twice. The turn fails
/// instead of the second use being given a synthesised id, because a result
/// is matched to its call by id and the provider's own id is evidence the
/// runtime does not rewrite.
pub fn ensure_distinct_call_ids(message: &ProviderMessage) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for call in message.tool_calls() {
        if !seen.insert(call.call_id.as_str()) {
            anyhow::bail!(
                "provider_duplicate_call_id: the provider issued tool call id {:?} more than once                  in one answer; the turn fails and no id is synthesised for the second use",
                call.call_id
            );
        }
    }
    Ok(())
}

/// Construct the one durable semantic answer for a completed provider turn.
/// Usage, request/response IDs, attempt/thread identity, and transport timing
/// are observation evidence and therefore cannot enter this value.
pub fn normalize_provider_call_answer(
    message: &ProviderMessage,
    finish_reason: Option<&str>,
) -> anyhow::Result<ryeos_provider_contract::ProviderCallAnswer> {
    ensure_distinct_call_ids(message)?;
    let answer = ryeos_provider_contract::ProviderCallAnswer {
        message: message.clone(),
        finish_reason: finish_reason.map(str::to_string),
    };
    answer.validate()?;
    Ok(answer)
}

/// A value captured for one tool call by a signed `tool_call_field` rule.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallArtefact {
    pub capture_id: String,
    pub value: Value,
}

#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// Incremental assistant text.
    Delta(String),
    /// Incremental reasoning/thinking text. Emitted when the provider
    /// streams thinking separately (extended thinking, Gemini
    /// thoughts, reasoning-model series). Not all providers produce these.
    ReasoningDelta(String),
    /// One completed opaque reasoning block captured by a signed capture
    /// rule. Meaningless to this crate beyond being stored and replayed.
    ReasoningArtefact { capture_id: String, value: Value },
    /// Complete tool call ready to dispatch.
    ToolUse {
        id: Option<String>,
        name: String,
        arguments: Value,
        /// Stable parser-owned key for byte metering; never derived from a
        /// provider/model identifier and unique within one response stream.
        stream_key: String,
        /// Exact byte length of the provider argument representation used by
        /// the parser before normalization/recovery.
        argument_bytes: usize,
        /// Set when the streamed argument JSON failed to parse and was
        /// recovered as `{}` (see [`MalformedArgs`]). `None` on a clean parse.
        /// Carried so the runner can attach the corruption fact to the
        /// `tool_use` braid event instead of surfacing a silent empty
        /// invocation the operator cannot connect to the upstream fault.
        malformed_args: Option<MalformedArgs>,
        /// A value a signed capture rule collected for this call, to be
        /// stored on the call's part and replayed by declared rule.
        artefact: Option<ToolCallArtefact>,
    },
    /// Partial tool call argument JSON streamed mid-flight.
    ///
    /// Some providers deliver tool arguments as `input_json_delta` chunks
    /// before the final `content_block_stop`. Surfacing the running
    /// accumulation here lets the runner emit progressive
    /// `cognition_out` events so the daemon (and ultimately the
    /// browser) can stream large structured outputs (e.g.
    /// `directive_return.response`) instead of waiting for the whole
    /// tool call to land at once.
    ToolUsePartial {
        id: Option<String>,
        name: String,
        stream_key: String,
        /// The new JSON fragment that just arrived (NOT the cumulative
        /// buffer — consumers get the delta and reconstruct the full
        /// state if they need it).
        delta: String,
        /// Total bytes of partial JSON accumulated so far for this
        /// tool call. Lets consumers know whether they're at the start
        /// (and may need to skip past `{"response":"`) or in the middle.
        total_len: usize,
    },
    /// Cumulative usage update from the provider. Emitted mid-stream
    /// by providers that send incremental token counts.
    Usage(UsageUpdate),
    /// Provider warning (safety, truncation, partial failure) that
    /// doesn't terminate the stream.
    Warning { code: String, message: String },
    /// Stream is finished. Terminal event — runner stops consuming.
    /// Carries the normalized finish reason and the raw provider string.
    Finish {
        reason: FinishReason,
        raw: Option<String>,
    },
}

/// Diagnostic fact recorded when a streamed tool-call's argument JSON could
/// not be parsed and was recovered as an empty object. Attached to the
/// `tool_use` braid event so an operator sees "args corrupted upstream" and can
/// correlate the empty invocation with the raw bytes by hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedArgs {
    /// SHA-256 (hex) of the raw, unparseable argument bytes.
    pub sha256: String,
    /// Byte length of the raw arguments before recovery.
    pub raw_len: usize,
}

/// Normalized finish reason across all provider families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinishReason {
    /// Model produced end-of-turn.
    Stop,
    /// Model wants tools dispatched.
    ToolCalls,
    /// Hit max_tokens / output length limit.
    Length,
    /// Content filtered by provider safety.
    ContentFilter,
    /// Unmappable; check raw string.
    Other,
}

/// Cumulative token usage from the provider.
#[derive(Debug, Clone, Default)]
pub struct UsageUpdate {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub cache_miss_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
    pub anomalies: Vec<String>,
}

/// Whether a reply has nothing to act on: no tool call and no text beyond
/// whitespace. A reply holding only reasoning is empty.
pub fn is_empty_reply(message: &ProviderMessage) -> bool {
    !message.has_tool_calls() && message.text().is_none_or(|text| text.trim().is_empty())
}

/// Normalize a provider-specific finish reason string to a canonical enum.
/// Case-insensitive: Gemini sends uppercase `"STOP"`, another provider sends
/// lowercase `"end_turn"`, a third sends lowercase `"stop"`.
pub fn normalize_finish_reason(raw: Option<&str>) -> FinishReason {
    let lower = raw.map(|s| s.to_ascii_lowercase());
    match lower.as_deref() {
        Some("stop") | Some("end_turn") | Some("end_of_turn") => FinishReason::Stop,
        Some("tool_calls") | Some("function_call") | Some("tool_use") => FinishReason::ToolCalls,
        Some("length") | Some("max_tokens") | Some("model_length") => FinishReason::Length,
        Some("content_filter") | Some("safety") | Some("recitation") | Some("blocklist") => {
            FinishReason::ContentFilter
        }
        _ => FinishReason::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_reply_has_no_call_and_no_text_beyond_whitespace() {
        use ryeos_provider_contract::ReasoningPart;
        let reasoning = Part::Reasoning(ReasoningPart {
            text: Some("thinking".to_string()),
            artefact: None,
        });
        let assistant = |parts: Vec<Part>| ProviderMessage::new(Role::Assistant, parts);
        assert!(is_empty_reply(&assistant(vec![])));
        assert!(is_empty_reply(&assistant(vec![reasoning.clone()])));
        assert!(is_empty_reply(&assistant(vec![Part::text(" \n\t ")])));
        assert!(is_empty_reply(&assistant(vec![
            reasoning.clone(),
            Part::text("")
        ])));
        assert!(!is_empty_reply(&assistant(vec![Part::text("answer")])));
        assert!(!is_empty_reply(&assistant(vec![
            reasoning,
            Part::tool_call("c1", "t", serde_json::json!({})),
        ])));
    }

    #[test]
    fn the_compaction_policy_refuses_values_that_cannot_work() {
        assert!(CompactionConfig::default().validate().is_ok());
        for bad in [
            "trigger_ratio: 0\n",
            "trigger_ratio: 1.5\n",
            "min_reduction_ratio: 1\n",
            "keep_turns: 0\n",
            "summary:\n    input_ratio: 0\n",
            "enabled: true\n  overflow_codes: []\n",
        ] {
            let config: CompactionConfig =
                serde_yaml::from_str(&bad.replace("\n  ", "\n")).unwrap();
            assert!(config.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_compaction_policy_is_off_by_default_and_every_field_is_defaulted() {
        let config: ContinuationRuntimeConfig = serde_yaml::from_str("{}").unwrap();
        assert!(!config.compaction.enabled);
        assert_eq!(config.compaction.trigger_ratio, 0.70);
        assert_eq!(config.compaction.keep_turns, 6);
        assert_eq!(config.compaction.min_turns_between, 4);
        assert_eq!(config.compaction.max_overflow_recoveries_per_chain, 2);
        assert_eq!(
            config.compaction.overflow_codes,
            ["provider_context_length_exceeded"]
        );
        assert_eq!(config.compaction.summary.mode, SummaryMode::Model);
        assert_eq!(config.compaction.on_pressure, CompactionOnPressure::Compact);

        let tuned: ContinuationRuntimeConfig = serde_yaml::from_str(
            "compaction:\n  enabled: true\n  on_pressure: observe\n  summary:\n    mode: none\n",
        )
        .unwrap();
        assert!(tuned.compaction.enabled);
        assert_eq!(tuned.compaction.on_pressure, CompactionOnPressure::Observe);
        assert_eq!(tuned.compaction.summary.mode, SummaryMode::None);
        // The section refuses fields it does not know.
        assert!(
            serde_yaml::from_str::<ContinuationRuntimeConfig>("compaction:\n  trigger: 1\n")
                .is_err()
        );
    }

    #[test]
    fn an_assistant_message_keeps_reasoning_text_then_calls_in_order() {
        let message = ProviderMessage::assistant(
            Some("checking".to_string()),
            vec![ToolCall {
                id: Some("call_1".to_string()),
                name: "inspect".to_string(),
                arguments: serde_json::json!({"a": 1}),
            }],
            Some("thinking".to_string()),
        );
        let kinds: Vec<_> = message.parts.iter().map(|part| part.type_name()).collect();
        assert_eq!(kinds, ["reasoning", "text", "tool_call"]);
        assert_eq!(message.text().as_deref(), Some("checking"));
        assert_eq!(message.reasoning_text().as_deref(), Some("thinking"));
        assert_eq!(message.calls()[0].id.as_deref(), Some("call_1"));
        assert_eq!(message.calls().len(), 1);
        message.validate().unwrap();
    }

    #[test]
    fn a_tool_message_reads_its_call_id_and_result_text() {
        let message = ProviderMessage::tool_result("call_1", "4");
        assert_eq!(message.role(), "tool");
        assert_eq!(message.tool_call_id(), Some("call_1"));
        assert_eq!(message.text().as_deref(), Some("4"));
        message.validate().unwrap();
    }

    #[test]
    fn a_duplicate_provider_call_id_fails_with_a_clear_message() {
        let call = |name: &str| ToolCall {
            id: Some("dup".to_string()),
            name: name.to_string(),
            arguments: serde_json::json!({}),
        };
        let message = ProviderMessage::assistant(None, vec![call("a"), call("b")], None);
        let error = ensure_distinct_call_ids(&message).unwrap_err().to_string();
        assert!(error.contains("provider_duplicate_call_id"), "{error}");
        assert!(error.contains("no id is synthesised"), "{error}");
        assert!(normalize_provider_call_answer(&message, Some("tool_calls")).is_err());
    }

    #[test]
    fn a_synthesised_call_id_is_a_function_of_turn_and_position() {
        assert_eq!(synthesised_call_id(4, 0), "call_t4_0");
        assert_eq!(synthesised_call_id(4, 2), "call_t4_2");
    }

    #[test]
    fn provider_effect_answer_excludes_observation_texture() {
        let message = ProviderMessage::assistant(
            Some("answer".to_string()),
            Vec::new(),
            Some("reasoning".to_string()),
        );
        let first = normalize_provider_call_answer(&message, Some("stop")).unwrap();
        let second = normalize_provider_call_answer(&message, Some("stop")).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.digest().unwrap(), second.digest().unwrap());
        let value = serde_json::to_value(first).unwrap();
        for observation_field in ["usage", "attempt_id", "thread_id", "response_id"] {
            assert!(value.get(observation_field).is_none());
        }
    }

    #[test]
    fn provider_effect_answer_refuses_non_assistant_or_unsafe_finish_reason() {
        let tool_message = ProviderMessage::tool_result("c1", "answer");
        assert!(normalize_provider_call_answer(&tool_message, Some("stop")).is_err());
        let message = ProviderMessage::assistant_text("answer");
        assert!(normalize_provider_call_answer(&message, Some(" stop ")).is_err());
    }

    // A config that omits the retry knobs must inherit the same sane values
    // as a fully-absent config — never 0 retries, an empty retryable-status
    // set, or 0ms backoff (a hot loop). The serde field defaults resolve
    // through the same fns as `impl Default`, so parse-path and Default agree.
    #[test]
    fn partial_config_inherits_retry_defaults_not_zero() {
        let cfg: ExecutionConfig =
            serde_yaml::from_str("category: \"ryeos-runtime\"\nretries: 5\n").unwrap();
        assert_eq!(cfg.retries, 5, "explicit value is honored");
        assert_eq!(
            cfg.retry_status_codes,
            vec![429, 500, 502, 503, 504, 529],
            "omitted status codes default to the retryable set, not empty"
        );
        assert_eq!(
            cfg.backoff_base_ms, 1000,
            "omitted backoff defaults to 1s, not a 0ms hot loop"
        );
        assert!(
            cfg.unknown_outcome_retry.is_none(),
            "an omitted unknown-outcome policy refuses such retries because a dropped stream has an uncertain provider outcome"
        );
        assert_eq!(cfg.backoff_max_ms, 60_000);
        assert_eq!(
            cfg.max_provider_output_tokens_per_turn,
            default_max_provider_output_tokens_per_turn(),
            "omitted provider output cap uses the configured default, not 0"
        );
        assert_eq!(
            cfg.max_stream_output_bytes_per_turn,
            default_max_stream_output_bytes_per_turn()
        );
        assert_eq!(
            cfg.max_provider_stream_frame_bytes,
            default_max_provider_stream_frame_bytes()
        );
    }

    #[test]
    fn empty_config_matches_struct_default() {
        let parsed: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        let default = ExecutionConfig::default();
        assert_eq!(parsed.retries, default.retries);
        assert_eq!(parsed.retry_status_codes, default.retry_status_codes);
        assert_eq!(parsed.backoff_base_ms, default.backoff_base_ms);
        assert_eq!(
            parsed.max_provider_output_tokens_per_turn,
            default.max_provider_output_tokens_per_turn
        );
        assert_eq!(
            parsed.max_stream_output_bytes_per_turn,
            default.max_stream_output_bytes_per_turn
        );
        assert_eq!(
            parsed.max_provider_stream_frame_bytes,
            default.max_provider_stream_frame_bytes
        );
        assert_eq!(parsed.unknown_outcome_retry, default.unknown_outcome_retry);
        assert_eq!(parsed.backoff_max_ms, default.backoff_max_ms);
        assert_eq!(parsed.retries, 2);
    }

    #[test]
    fn stream_output_byte_limit_is_independent_and_explicitly_disableable() {
        let disabled: ExecutionConfig = serde_yaml::from_str(
            "max_provider_output_tokens_per_turn: 10\nmax_stream_output_bytes_per_turn: 0\n",
        )
        .unwrap();
        assert_eq!(disabled.max_stream_output_bytes_per_turn, 0);

        let explicit: ExecutionConfig = serde_yaml::from_str(
            "max_provider_output_tokens_per_turn: 10\nmax_stream_output_bytes_per_turn: 123\n",
        )
        .unwrap();
        assert_eq!(explicit.max_stream_output_bytes_per_turn, 123);
    }

    #[test]
    fn removed_output_limit_key_is_rejected() {
        let error = serde_yaml::from_str::<ExecutionConfig>("max_output_tokens_per_turn: 10\n")
            .expect_err("removed key must not deserialize");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn removed_outcome_uncertain_retry_booleans_are_rejected() {
        for field in ["retry_on_timeout", "retry_mid_stream"] {
            let error = serde_yaml::from_str::<ExecutionConfig>(&format!("{field}: false\n"))
                .expect_err("removed key must not deserialize");
            assert!(error.to_string().contains("unknown field"));
        }
    }

    #[test]
    fn tool_image_limits_default_parse_and_validate() {
        let defaults: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(defaults.tool_images, ToolImagesConfig::default());
        let tight: ExecutionConfig = serde_yaml::from_str(
            "tool_images:\n  max_images_per_result: 1\n  max_images_per_run: 2\n",
        )
        .unwrap();
        tight.validate().unwrap();
        assert_eq!(tight.tool_images.max_images_per_result, 1);
        assert_eq!(
            tight.tool_images.max_bytes_per_run,
            default_tool_image_bytes_per_run()
        );
        let zero: ExecutionConfig =
            serde_yaml::from_str("tool_images:\n  max_images_per_run: 0\n").unwrap();
        assert!(zero.validate().is_err());
        assert!(serde_yaml::from_str::<ExecutionConfig>("tool_images:\n  unknown: 1\n").is_err());
    }

    #[test]
    fn tool_output_limits_default_parse_and_validate() {
        let defaults: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(defaults.tool_output, ToolOutputConfig::default());
        defaults.validate().unwrap();
        let tight: ExecutionConfig = serde_yaml::from_str(
            "tool_output:\n  spill_threshold_bytes: 1000\n  preview_head_bytes: 400\n  preview_tail_bytes: 100\n  max_stored_bytes: 5000\n",
        )
        .unwrap();
        tight.validate().unwrap();
        // A preview that is not smaller than the threshold would not bound
        // anything.
        let wide: ExecutionConfig = serde_yaml::from_str(
            "tool_output:\n  spill_threshold_bytes: 1000\n  preview_head_bytes: 900\n  preview_tail_bytes: 100\n",
        )
        .unwrap();
        assert!(wide.validate().is_err());
        let zero: ExecutionConfig =
            serde_yaml::from_str("tool_output:\n  hard_cut_bytes: 0\n").unwrap();
        assert!(zero.validate().is_err());
        let small_store: ExecutionConfig =
            serde_yaml::from_str("tool_output:\n  max_stored_bytes: 10\n").unwrap();
        assert!(small_store.validate().is_err());
        assert!(serde_yaml::from_str::<ExecutionConfig>("tool_output:\n  unknown: 1\n").is_err());
    }

    #[test]
    fn loop_guards_default_parse_and_validate() {
        let defaults: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(defaults.loop_guards, LoopGuardsConfig::default());
        defaults.validate().unwrap();
        let off: ExecutionConfig =
            serde_yaml::from_str("loop_guards:\n  enabled: false\n  repeat_threshold: 0\n")
                .unwrap();
        off.validate().unwrap();
        for bad in [
            "loop_guards:\n  repeat_threshold: 1\n",
            "loop_guards:\n  grace_turns: 0\n",
            "loop_guards:\n  idle_turns: 0\n",
            "loop_guards:\n  window_turns: 4\n  repeat_threshold: 5\n",
            "loop_guards:\n  window_turns: 8\n  pingpong_cycles: 4\n  pingpong_max_period: 4\n",
            // 250 + 10 turns of history is more than a record carries.
            "loop_guards:\n  window_turns: 250\n  grace_turns: 10\n",
        ] {
            let cfg: ExecutionConfig = serde_yaml::from_str(bad).unwrap();
            assert!(cfg.validate().is_err(), "{bad}");
        }
        assert!(serde_yaml::from_str::<ExecutionConfig>("loop_guards:\n  unknown: 1\n").is_err());
    }

    #[test]
    fn unknown_outcome_retry_block_parses_and_validates() {
        let cfg: ExecutionConfig = serde_yaml::from_str(
            "retries: 4\nunknown_outcome_retry:\n  max_retries: 2\n  on: [timeout, mid_stream]\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        let policy = cfg.unknown_outcome_retry.as_ref().unwrap();
        assert_eq!(policy.max_retries, 2);
        assert_eq!(policy.on.len(), 2);

        let empty: ExecutionConfig =
            serde_yaml::from_str("unknown_outcome_retry:\n  max_retries: 1\n  on: []\n").unwrap();
        assert!(empty.validate().is_err());

        let unknown_class = serde_yaml::from_str::<ExecutionConfig>(
            "unknown_outcome_retry:\n  max_retries: 1\n  on: [reset]\n",
        );
        assert!(unknown_class.is_err());

        let over: ExecutionConfig = serde_yaml::from_str(
            "retries: 1\nunknown_outcome_retry:\n  max_retries: 2\n  on: [timeout]\n",
        )
        .unwrap();
        let error = over.validate().unwrap_err();
        assert!(error.to_string().contains("must not exceed"));
    }

    #[test]
    fn output_limit_policy_parses_and_validates_its_message() {
        let cfg: ExecutionConfig = serde_yaml::from_str(
            "on_output_limit:\n  max_consecutive: 2\n  message: \"Continue from where it stopped.\"\n",
        )
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.on_output_limit.as_ref().unwrap().max_consecutive, 2);
        assert!(ExecutionConfig::default().on_output_limit.is_none());

        let blank: ExecutionConfig =
            serde_yaml::from_str("on_output_limit:\n  max_consecutive: 1\n  message: \"  \"\n")
                .unwrap();
        assert!(blank.validate().is_err());
        assert!(
            serde_yaml::from_str::<ExecutionConfig>("on_output_limit:\n  max_consecutive: 1\n")
                .is_err()
        );
    }

    #[test]
    fn retry_after_cap_defaults_to_a_minute_and_zero_means_ignore() {
        let cfg: ExecutionConfig = serde_yaml::from_str("retries: 1\n").unwrap();
        assert_eq!(cfg.retry_after_max_ms, 60_000);
        assert_eq!(
            ExecutionConfig::default().retry_after_max_ms,
            cfg.retry_after_max_ms
        );
        cfg.validate().unwrap();
        let ignore: ExecutionConfig = serde_yaml::from_str("retry_after_max_ms: 0\n").unwrap();
        ignore.validate().unwrap();
        let at_base: ExecutionConfig = serde_yaml::from_str(
            "backoff_base_ms: 2000\nbackoff_max_ms: 9000\nretry_after_max_ms: 2000\n",
        )
        .unwrap();
        at_base.validate().unwrap();
    }

    #[test]
    fn a_retry_after_cap_below_the_backoff_base_is_refused_naming_both() {
        let cfg: ExecutionConfig = serde_yaml::from_str(
            "backoff_base_ms: 2000\nbackoff_max_ms: 9000\nretry_after_max_ms: 1999\n",
        )
        .unwrap();
        let error = cfg.validate().unwrap_err().to_string();
        assert!(error.contains("retry_after_max_ms (1999)"), "{error}");
        assert!(error.contains("backoff_base_ms (2000)"), "{error}");
    }

    #[test]
    fn backoff_cap_below_base_is_rejected() {
        let cfg: ExecutionConfig =
            serde_yaml::from_str("backoff_base_ms: 2000\nbackoff_max_ms: 1000\n").unwrap();
        assert!(cfg.validate().is_err());
    }
}

#[cfg(test)]
mod tool_concurrency_tests {
    use super::ExecutionConfig;

    #[test]
    fn observing_hooks_per_turn_defaults_to_64_and_refuses_values_that_cannot_work() {
        let config: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(config.observing_hooks_per_turn, 64);
        assert!(config.validate().is_ok());
        for bad in [0, 1025] {
            let config: ExecutionConfig =
                serde_yaml::from_str(&format!("observing_hooks_per_turn: {bad}")).unwrap();
            assert!(config.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn tool_concurrency_defaults_to_four_and_validates_range() {
        let config = ExecutionConfig::default();
        assert_eq!(config.tool_concurrency, 4);
        config.validate().unwrap();

        let serial = ExecutionConfig {
            tool_concurrency: 1,
            ..ExecutionConfig::default()
        };
        serial.validate().unwrap();
        let max = ExecutionConfig {
            tool_concurrency: 16,
            ..ExecutionConfig::default()
        };
        max.validate().unwrap();

        for invalid in [0_u32, 17, 1000] {
            let config = ExecutionConfig {
                tool_concurrency: invalid,
                ..ExecutionConfig::default()
            };
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains("tool_concurrency"), "{error}");
        }

        // Unauthored config decodes to the default through serde.
        let decoded: ExecutionConfig = serde_yaml::from_str("{}").unwrap();
        assert_eq!(decoded.tool_concurrency, 4);
    }
}
