use std::io::Read;

use anyhow::{Context, Result};
use serde_json::json;

mod adapter;
mod ask_user;
mod bootstrap;
mod budget;
mod compaction;
mod continuation;
mod delegate;
mod directive;
mod dispatcher;
mod estimate;
#[cfg(test)]
mod expression_inventory_tests;
mod harness;
mod image_sniff;
mod launch_records;
mod loop_guards;
mod plan;
mod provider_adapter;
mod provider_transport_timing;
mod result_guard;
mod resume;
mod run_clock;
mod runner;
mod spend_verifier;
mod startup_timing;
mod tool_images;

use ryeos_directive_definition::{PROVIDER_SNAPSHOT_KEY, ResolvedProviderSnapshot};
use ryeos_runtime::envelope::{LaunchEnvelope, RuntimeResult, RuntimeResultStatus};

/// Typed refusal for a durable directive whose prompt reads a run-scoped root.
const DURABLE_DIRECTIVE_READS_RUN_SCOPED_ROOT: &str = "durable_directive_reads_run_scoped_root";

fn reference_path(reference: &ryeos_runtime::Reference) -> String {
    let mut path = reference.root().to_owned();
    for segment in reference.segments() {
        match segment {
            ryeos_runtime::ReferenceSegment::Key(key) => {
                path.push('.');
                path.push_str(key);
            }
            ryeos_runtime::ReferenceSegment::Index(index) => path.push_str(&format!("[{index}]")),
            ryeos_runtime::ReferenceSegment::Dynamic => path.push_str("[*]"),
        }
    }
    path
}

/// Compile the directive-owned stimulus field and derive its exact input-key
/// references from the AST. Inventory tests call this same boundary without
/// manufacturing runtime values.
///
/// A directive whose provider calls are recorded or sealed is keyed by its
/// request body, so its prompt may not read the run-scoped `execution` root
/// (the scheduled fire's id and times differ on every fire).
fn compile_stimulus(
    prompt_template: &str,
    provider_effects_recorded: bool,
) -> Result<(
    ryeos_runtime::CompiledTemplate,
    std::collections::BTreeSet<String>,
)> {
    let compilation_limits = ryeos_runtime::CompilationLimits::default();
    let compiled = ryeos_runtime::compile_template_for(
        prompt_template,
        "directive.user_prompt",
        &compilation_limits,
    )?;

    let mut referenced_inputs = std::collections::BTreeSet::new();
    for reference in compiled.references().iter() {
        match reference.root() {
            "inputs" => {
                if reference.is_dynamic() {
                    anyhow::bail!(
                        "directive user prompt cannot use a dynamic inputs[...] reference; \
                         use an exact inputs.name or inputs[\"name\"] reference"
                    );
                }
                match reference.segments() {
                    [ryeos_runtime::ReferenceSegment::Key(key)] => {
                        referenced_inputs.insert(key.clone());
                    }
                    _ => anyhow::bail!(
                        "directive user prompt references must name exactly one input with \
                         inputs.name or inputs[\"name\"]"
                    ),
                }
            }
            "execution" if provider_effects_recorded => {
                anyhow::bail!(
                    "{DURABLE_DIRECTIVE_READS_RUN_SCOPED_ROOT}: the directive declares durable \
                     provider effects but its prompt reads the run-scoped root `execution` at \
                     `{}`; a recorded provider call is keyed by its request body, so the prompt \
                     must be stable across runs (declare the directive `live`, or pass a stable \
                     value through inputs)",
                    reference_path(reference)
                );
            }
            "execution" => {
                if reference.is_dynamic()
                    || !matches!(
                        reference.segments().first(),
                        Some(ryeos_runtime::ReferenceSegment::Key(key)) if key == "schedule"
                    )
                {
                    anyhow::bail!(
                        "directive user prompt execution references must use the static \
                         execution.schedule namespace"
                    );
                }
            }
            _ => anyhow::bail!(
                "directive user prompt expression root `{}` is not available; only `inputs` and `execution` are allowed",
                reference.root()
            ),
        }
    }

    Ok((compiled, referenced_inputs))
}

/// Render the stimulus that opens a run, then append inputs the authored
/// template did not reference directly.
///
/// Callers invoke this only on fresh launches. A follow-up injects
/// its input instead (see [`follow_up_stimulus`]), and a
/// suppressed machine continuation must not call it: its unused prompt is
/// deliberately neither compiled nor rendered.
fn render_stimulus(
    prompt_template: &str,
    inputs: &serde_json::Value,
    scheduled_fire: Option<&ryeos_engine::contracts::ScheduledFireContext>,
    provider_effects_recorded: bool,
) -> Result<String> {
    let evaluation_limits = ryeos_runtime::EvaluationLimits::default();
    render_stimulus_with_limits(
        prompt_template,
        inputs,
        scheduled_fire,
        provider_effects_recorded,
        &evaluation_limits,
    )
}

/// The stimulus of a follow-up is its input, carried by
/// `threads.input` as `{"input": <text>}`. The directive's opening template was
/// authored against its launch inputs and is already in the folded chain:
/// rendering it again against the follow-up inputs would repeat the opening
/// turn, and would refuse every template that names a launch input.
fn follow_up_stimulus(inputs: &serde_json::Value) -> Result<String> {
    if let Some(fields) = inputs.as_object()
        && fields.len() == 1
        && let Some(serde_json::Value::String(input)) = fields.get("input")
    {
        return Ok(input.clone());
    }
    anyhow::bail!("follow-up inputs must be exactly {{\"input\": <string>}}")
}

fn render_stimulus_with_limits(
    prompt_template: &str,
    inputs: &serde_json::Value,
    scheduled_fire: Option<&ryeos_engine::contracts::ScheduledFireContext>,
    provider_effects_recorded: bool,
    evaluation_limits: &ryeos_runtime::EvaluationLimits,
) -> Result<String> {
    let (compiled, referenced_inputs) =
        compile_stimulus(prompt_template, provider_effects_recorded)?;

    let execution = ryeos_engine::scheduled_fire_context::execution_context_value(scheduled_fire);
    let context = ryeos_runtime::EvaluationContext::new()
        .with_root("inputs", inputs)
        .with_root("execution", &execution);
    let mut session = ryeos_runtime::EvaluationSession::with_context(&context, evaluation_limits);
    let rendered_prompt = match session.render_template(&compiled)? {
        serde_json::Value::String(rendered) => rendered,
        other => anyhow::bail!("directive body expression produced a non-string value: {other}"),
    };

    // Surface only inputs the compiled AST did not place explicitly.
    let prompt = match inputs.as_object() {
        Some(obj) if !obj.is_empty() => {
            let leftover_count = obj
                .iter()
                .filter(|(key, _)| !referenced_inputs.contains(key.as_str()))
                .count();
            if leftover_count == 0 {
                rendered_prompt
            } else {
                let field = "directive.user_prompt.unreferenced_inputs";
                session.charge_container_elements(leftover_count, field)?;
                session.charge_allocation(
                    leftover_count
                        .saturating_mul(std::mem::size_of::<(String, serde_json::Value)>()),
                    field,
                )?;
                let mut leftover = serde_json::Map::with_capacity(leftover_count);
                for (key, value) in obj
                    .iter()
                    .filter(|(key, _)| !referenced_inputs.contains(key.as_str()))
                {
                    let key = session.clone_string(key, field)?;
                    let value = session.clone_value(value, field)?;
                    leftover.insert(key, value);
                }
                let rendered_inputs =
                    session.stringify_json(&serde_json::Value::Object(leftover), field)?;
                session.assemble_string(
                    &[&rendered_prompt, "\n\nInputs:\n", &rendered_inputs],
                    "directive.user_prompt",
                )?
            }
        }
        _ => rendered_prompt,
    };
    Ok(prompt)
}

fn main() {
    let main_started_at = std::time::Instant::now();
    startup_timing::init(main_started_at);
    ryeos_tracing::init_subscriber(ryeos_tracing::SubscriberConfig::for_directive_runtime());

    let result = run_directive();
    startup_timing::emit_process_exit_summary();
    let exit_code = match result {
        Ok(runtime_result) => {
            let output = serde_json::to_string(&runtime_result).unwrap_or_else(|e| {
                serde_json::to_string(&json!({
                    "success": false,
                    "status": RuntimeResultStatus::Failed,
                    "thread_id": "",
                    "result": format!("serialization error: {}", e),
                    "outputs": {},
                    "cost": null,
                    "warnings": [],
                }))
                .unwrap()
            });
            println!("{}", output);
            0
        }
        Err(err) => {
            if let Some(recovery) = ryeos_runtime::process_outcome::recovery_required_in_chain(&err)
            {
                let output = serde_json::to_string(&recovery.control())
                    .expect("typed runtime process-control envelope serializes");
                println!("{output}");
                return;
            }
            // Bootstrap / I/O failures pre-runner. Surface the full error
            // chain on stderr — the daemon captures stderr into the
            // RuntimeResult fallback path (`launch.rs` !result.success
            // branch) and tracing alone never showed the underlying
            // `anyhow::Error`. Without this, P3b.4 / P3b.5 failures appear
            // as opaque "runtime exited non-zero" with only the early
            // tracing lines visible (oracle-flagged P3b.4 diagnostic gap).
            eprintln!("ryeos-directive-runtime fatal: {err:#}");
            1
        }
    };

    std::process::exit(exit_code);
}

fn run_directive() -> Result<RuntimeResult> {
    let mut stdin_data = Vec::new();
    std::io::stdin().read_to_end(&mut stdin_data)?;

    let envelope: LaunchEnvelope = match serde_json::from_slice(&stdin_data) {
        Ok(e) => e,
        Err(e) => {
            return Ok(RuntimeResult {
                success: false,
                status: RuntimeResultStatus::Failed,
                thread_id: String::new(),
                result: Some(json!(format!("invalid envelope: {}", e))),
                outputs: json!({}),
                cost: None,
                warnings: Vec::new(),
            });
        }
    };
    startup_timing::set_identity(&envelope.invocation_id, &envelope.thread_id);
    startup_timing::mark_envelope_parsed();
    #[cfg(feature = "latency-profiling")]
    startup_timing::record_profiling_enabled();

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(run_with_envelope(envelope))
}

async fn run_with_envelope(mut envelope: LaunchEnvelope) -> Result<RuntimeResult> {
    envelope
        .validate_wire()
        .map_err(|reason| anyhow::anyhow!("{reason}"))?;
    let observed_effective_digest = envelope.resolution().effective_definition_digest()?;
    if &observed_effective_digest != envelope.effective_definition_digest() {
        anyhow::bail!(
            "directive effective definition digest mismatch: envelope={}, observed={}",
            envelope.effective_definition_digest(),
            observed_effective_digest
        );
    }

    // The runtime no longer parses the directive body or walks extends.
    // The daemon-side extends-chain composer (handler:ryeos/core/extends-chain)
    // has already produced
    // `envelope.resolution.composed = KindComposedView::ExtendsChain(...)`
    // — we hand that view straight into bootstrap.

    let thread_auth_token = std::env::var("RYEOSD_THREAD_AUTH_TOKEN")
        .expect("RYEOSD_THREAD_AUTH_TOKEN must be set by daemon");
    let callback = ryeos_runtime::callback_client::CallbackClient::new(
        &envelope.callback,
        &envelope.thread_id,
        &thread_auth_token,
    );

    // Establish runtime lifecycle BEFORE any other durable callback. The
    // process attachment lets restart reconciliation distinguish this live
    // runtime from a crashed one; the running transition then opens the
    // mutation surface used by thread_continued and the opening stimulus.
    // Both lifecycle calls precede resume replay and are resume-critical.
    startup_timing::mark_attach_process_started();
    callback.attach_current_process().await?;
    startup_timing::mark_attach_process_done();
    // The directive bootstrap emits the opening cognition before Runner enters
    // its state machine. Cross the lifecycle boundary immediately after process
    // attachment so every subsequent durable callback is authored by a running
    // thread. Runner's Init mark remains an idempotent defense for alternate
    // harnesses and resume entry points.
    startup_timing::mark_mark_running_started();
    callback
        .mark_running()
        .await
        .context("failed to mark directive runtime running after attach")?;
    startup_timing::mark_mark_running_done();

    let mut runtime_data = std::mem::take(&mut envelope.runtime_data);
    let provider_snapshot: ResolvedProviderSnapshot = ResolvedProviderSnapshot::from_sealed_value(
        runtime_data.remove(PROVIDER_SNAPSHOT_KEY).ok_or_else(|| {
            anyhow::anyhow!("launch runtime_data missing required {PROVIDER_SNAPSHOT_KEY} value")
        })?,
    )?;
    // Execution, continuation and capability risk are sealed by launch
    // preparation, already clamped under their bundle-and-node ceilings; the
    // runtime reads no config of its own.
    let sealed_runtime_config = bootstrap::take_sealed_runtime_config(&mut runtime_data)?;
    if !runtime_data.is_empty() {
        anyhow::bail!(
            "launch runtime_data contains undeclared leftovers after consuming the sealed \
             launch values: {:?}",
            runtime_data.keys().collect::<Vec<_>>()
        );
    }

    let bootstrap_output = bootstrap::bootstrap(
        &envelope.resolution().composed,
        &envelope.policy.hard_limits,
        sealed_runtime_config,
        &envelope.inventory,
        &provider_snapshot,
    )?;
    startup_timing::mark_bootstrap_done();

    let provider = bootstrap_output.provider.clone();
    let provider_id = bootstrap_output.provider_id.clone();
    let model_name = bootstrap_output.model_name.clone();
    let context_window = bootstrap_output.context_window;
    let execution = bootstrap_output.config.execution.clone();
    let sampling = bootstrap_output.sampling.clone();
    let reasoning = bootstrap_output.reasoning.clone();
    let matched_profile = provider_snapshot.matched_profile.clone();
    let config_hash = provider_snapshot.config_hash.clone();

    // Decode the sealed financial authority and daemon-minted accounting
    // scope. Strictly typed and validated at startup: a ledger-eligible
    // authority (Paid / ExplicitlyFree) without scope — or scope without such
    // an authority — is a launch-contract violation and fails before any
    // provider work can start.
    let financial_authority = match envelope.financial_authority.take() {
        Some(value) => {
            let authority: ryeos_accounting::ProviderAccountingAuthority =
                serde_json::from_value(value)
                    .map_err(|e| anyhow::anyhow!("invalid launch financial_authority: {e}"))?;
            authority.validate().map_err(|e| {
                anyhow::anyhow!("launch financial_authority failed validation: {e}")
            })?;
            if authority.config_hash != config_hash {
                anyhow::bail!(
                    "launch financial_authority config hash `{}` contradicts the resolved \
                     provider snapshot `{config_hash}`",
                    authority.config_hash
                );
            }
            Some(authority)
        }
        None => None,
    };
    let accounting_scope = envelope.accounting_scope.take();
    let ledger_route = matches!(
        financial_authority
            .as_ref()
            .map(|authority| &authority.spend_bound),
        Some(
            ryeos_accounting::SpendBoundAuthority::Paid { .. }
                | ryeos_accounting::SpendBoundAuthority::ExplicitlyFree { .. }
        )
    );
    if ledger_route && accounting_scope.is_none() {
        anyhow::bail!(
            "launch-contract violation: a Paid/ExplicitlyFree financial authority requires \
             daemon-minted accounting scope identities, but the envelope carries none"
        );
    }
    // The converse is legal: every managed execution owns an accounting
    // scope (plan §5.1) even on advisory routes — the scope simply goes
    // unused by this runtime's attempt lifecycle.
    // Hard budget mode is valid only where the daemon reservation ledger
    // backs the route; on advisory routes it must fail at startup rather
    // than silently degrade into settled mode.
    if execution.accounting.budget_mode == directive::AccountingBudgetMode::Hard && !ledger_route {
        anyhow::bail!(
            "provider_accounting_policy_invalid: accounting.budget_mode=hard requires a Paid \
             or ExplicitlyFree sealed financial authority; this route is advisory-only"
        );
    }

    let harness = harness::Harness::new(
        &envelope.policy,
        envelope.request.depth,
        bootstrap_output.config.risk_policy.clone(),
    );

    // Wire SIGTERM → harness cancelled flag so runner can exit cleanly, and
    // tell the daemon this runtime saw its stop. The daemon admits that one
    // record after the stop and answers it with an acknowledgement; a refused
    // or failed append changes nothing about the cancellation itself.
    {
        let cancelled = harness.cancelled_flag();
        let observer = callback.clone();
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("failed to install SIGTERM handler")?;
        tokio::spawn(async move {
            sigterm.recv().await;
            cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
            tracing::info!("received SIGTERM, cancellation requested");
            if let Err(error) = observer
                .append_runtime_event(
                    ryeos_runtime::RuntimeEventType::ThreadStopObserved,
                    serde_json::json!({ "via": "sigterm" }),
                )
                .await
            {
                tracing::warn!(error = %format!("{error:#}"), "could not record the observed stop");
            }
        });
    }

    // Wire SIGUSR1 → harness interrupt flag (live intervention). This MUST set
    // the flag at signal-DELIVERY time, not at async-task-poll time: the runner
    // clears any stale interrupt at the turn boundary before streaming, so a
    // signal delivered between turns has to be visible to that boundary clear.
    // A tokio::signal task sets the flag only when the task is next polled, which
    // can land AFTER the boundary clear — the flag would then cut the fresh
    // cognition (stale-interrupt race). `signal_hook::flag::register` installs a
    // synchronous handler that stores `true` into the shared atomic the instant
    // the signal arrives (an atomic store is async-signal-safe), closing that
    // race. It coexists with tokio's SIGTERM handler via signal-hook-registry and
    // stays armed for the process lifetime (repeatable). SIGTERM keeps its async
    // task: a late cancel only finalizes later, it never cuts-then-continues.
    signal_hook::flag::register(signal_hook::consts::SIGUSR1, harness.interrupted_flag())
        .context("failed to register SIGUSR1 live-interrupt flag")?;
    let budget = budget::BudgetTracker::new(envelope.policy.hard_limits.spend_usd);

    let hooks = bootstrap_output.config.hooks.clone();

    #[cfg(feature = "latency-profiling")]
    {
        let request_input_bytes = envelope
            .request
            .inputs
            .as_object()
            .map(|inputs| {
                inputs
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.clone(),
                            serde_json::to_vec(value).map_or(u64::MAX, |bytes| bytes.len() as u64),
                        )
                    })
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        startup_timing::record_prompt_source_composition(
            &bootstrap_output.provider_id,
            &bootstrap_output.model_name,
            bootstrap_output.config.user_prompt.len(),
            bootstrap_output
                .config
                .system_prompt
                .as_ref()
                .map_or(0, String::len),
            bootstrap_output
                .config
                .context_before
                .as_ref()
                .map_or(0, String::len),
            bootstrap_output
                .config
                .context_after
                .as_ref()
                .map_or(0, String::len),
            bootstrap_output.config.tools.len(),
            &request_input_bytes,
        );
    }

    // The opening stimulus is rendered only on a fresh launch; a
    // follow-up injects its input instead. A MACHINE continuation suppresses it
    // entirely and never renders — a changed/broken prompt template must not be
    // able to abort a cut-off task that asks for nothing new.
    // A daemon native-resume respawns this exact thread. Its original launch
    // envelope may still name a continuation predecessor, but replay authority
    // is the current thread's full upstream path, not that stale predecessor.
    let same_thread_resume = ryeos_runtime::CheckpointWriter::is_resume();
    let resume_id = if same_thread_resume {
        Some(envelope.thread_id.clone())
    } else {
        envelope.request.previous_thread_id.clone()
    };

    // The frame this launch gives the model: system text, tool inventory,
    // request options and provider configuration. A fresh launch records it;
    // a resume records it only when it differs from the frame on the chain.
    let launch_inventory = runner::launch_inventory(
        &bootstrap_output.config.tools,
        harness.effective_caps(),
        bootstrap_output.config.outputs.as_deref(),
        harness.run_clock().is_some(),
        bootstrap_output.config.plan.is_some(),
        bootstrap_output.config.delegates.as_ref(),
    );
    let mut launch_frame = launch_records::build_frame(
        1,
        &launch_records::FrameSource {
            system_prompt: bootstrap_output.config.system_prompt.as_deref(),
            inventory: &launch_inventory,
            model: &model_name,
            reasoning: reasoning.as_ref(),
            sampling: sampling.as_ref(),
            max_output_tokens: execution.max_provider_output_tokens_per_turn,
            provider_config_hash: &config_hash,
        },
    )?;
    drop(launch_inventory);
    let launch_key = format!("launch:{}", envelope.thread_id);
    let chain_depth_limit = bootstrap_output
        .config
        .continuation_runtime
        .chain_depth_limit;
    if let Err(refusal) = bootstrap_output
        .config
        .continuation_runtime
        .compaction
        .validate()
    {
        return runner::refuse_launch(
            &callback,
            &envelope.thread_id,
            &format!("compaction_policy_invalid: {refusal}"),
            budget.cost(),
        )
        .await;
    }
    let compaction_policy = bootstrap_output
        .config
        .continuation_runtime
        .compaction
        .clone();

    // What a recovery rebuilds. A thread that lost its process before it
    // wrote any launch record has nothing to rebuild and launches fresh.
    let resume_state = match &resume_id {
        Some(resume_id) => {
            let carry_turns = bootstrap_output
                .config
                .continuation_runtime
                .resolve_carry_turns(bootstrap_output.config.continuation.declared_carry_turns());
            let resume_mode = if same_thread_resume {
                resume::ResumeMode::NativeSameThread
            } else {
                resume::ResumeMode::Continuation
            };
            let carry = resume::CarryPolicy {
                carry_turns,
                start_tokens: bootstrap_output
                    .config
                    .continuation_runtime
                    .successor_start_tokens,
                ceiling_tokens: (context_window as f64
                    * bootstrap_output
                        .config
                        .continuation_runtime
                        .context_threshold_ratio) as u64,
            };
            let loaded = match resume::load_resume_state(
                &callback,
                resume_id,
                carry,
                resume_mode,
                provider
                    .image_input
                    .as_ref()
                    .and_then(|image_input| image_input.accepts.as_ref()),
            )
            .await
            {
                Ok(loaded) => loaded,
                // A conversation the provider would reject is a typed refusal
                // settled on the thread, not a process error the daemon can
                // only report as an exit without finalization.
                Err(error) => {
                    if let Some(ceiling) = error
                        .downcast_ref::<ryeos_runtime::callback_client::ReplayCeilingExceeded>(
                    ) {
                        return runner::refuse_launch(
                            &callback,
                            &envelope.thread_id,
                            &ceiling.to_string(),
                            budget.cost(),
                        )
                        .await;
                    }
                    if let Some(refusal) = error.downcast_ref::<resume::ResumeFoldError>() {
                        return runner::refuse_launch(
                            &callback,
                            &envelope.thread_id,
                            &refusal.to_string(),
                            budget.cost(),
                        )
                        .await;
                    }
                    return Err(error);
                }
            };
            // A compacted start still over the window is only workable when the
            // policy can compact it again.
            if loaded.start_over_ceiling
                && !bootstrap_output
                    .config
                    .continuation_runtime
                    .compaction
                    .enabled
            {
                return runner::refuse_launch(
                    &callback,
                    &envelope.thread_id,
                    &resume::ResumeFoldError::CompactedStartExceedsWindow {
                        ceiling: carry.ceiling_tokens,
                    }
                    .to_string(),
                    budget.cost(),
                )
                .await;
            }
            (!(same_thread_resume && loaded.has_no_launch_records())).then_some(loaded)
        }
        None => None,
    };

    let mut runner_inst = if let Some(mut resume_state) = resume_state {
        // The edge into this thread: a machine continuation extends the
        // chain's machine depth, a follow-up starts it again.
        if !same_thread_resume {
            resume_state.chain_depth = if envelope.request.suppress_stimulus {
                resume_state.chain_depth.saturating_add(1)
            } else {
                0
            };
        }
        // A provider entry may refuse a mid-conversation change of the system
        // text, the tool inventory or the reasoning policy. That is decided
        // before the thread is continued or anything is recorded, so a refused
        // launch leaves the chain exactly as it was.
        if let Some(recorded) = &resume_state.frame
            && let Some(refusal) = runner::refuse_frame_change(
                &callback,
                &envelope.thread_id,
                &provider,
                recorded,
                &launch_frame.payload,
                budget.cost(),
            )
            .await
        {
            return refusal;
        }
        // The frame in force: the one the chain recorded, unless this launch
        // gives the model something different, which is recorded as the next
        // frame. A change a provider entry refuses was ruled out above.
        let frame_to_record = match &resume_state.frame {
            Some(recorded) if recorded.same_as(&launch_frame.payload) => None,
            Some(recorded) => {
                launch_frame.payload.frame_seq = recorded.frame_seq + 1;
                Some(launch_frame.clone())
            }
            None => Some(launch_frame.clone()),
        };
        let system_prompt = match &frame_to_record {
            Some(frame) => frame.payload.system_text(),
            None => resume_state
                .frame
                .as_ref()
                .and_then(|recorded| recorded.system_text()),
        };

        // Operator follow-up: record the new stimulus as a `cognition_in`
        // AFTER folding the chain (so the replay does not double-count it),
        // in one batch with the frame when there is one, then seed it as the
        // live provider message this run answers. `role` here is the
        // provider-wire mapping, not a substrate concept.
        //
        // A MACHINE continuation (limit cut-off) suppresses this: it folds the
        // chain and resumes the cut-off task with nothing new asked — `inputs`
        // are the source's originals, already present in the folded chain, so
        // re-injecting them would double the opening stimulus.
        let mut inputs = Vec::new();
        if !same_thread_resume && !envelope.request.suppress_stimulus {
            let rendered_prompt = follow_up_stimulus(&envelope.request.inputs)?;
            inputs.push(launch_records::follow_up_input(rendered_prompt.as_str()));
        }
        if frame_to_record.is_some() || !inputs.is_empty() {
            let key = match (&frame_to_record, inputs.is_empty()) {
                (Some(frame), true) => {
                    format!("frame:{}:{}", envelope.thread_id, frame.payload.frame_seq)
                }
                _ => launch_key.clone(),
            };
            callback
                .emit_launch_records(frame_to_record.as_ref(), &inputs, &key)
                .await?;
        }
        resume_state
            .messages
            .extend(launch_records::messages_of(&inputs));

        runner::Runner::from_resume(
            resume_state,
            runner::RunnerConfig {
                messages: vec![], // overridden by from_resume with resume.messages
                tools: bootstrap_output.config.tools,
                argument_schemas: bootstrap_output.config.argument_schemas,
                system_prompt,
                harness,
                budget,
                callback,
                context_window,
                provider_config: provider,
                provider_id,
                provider_effects_recorded: bootstrap_output.config.provider_effects_recorded,
                matched_profile,
                config_hash,
                financial_authority,
                accounting_scope,
                execution,
                model_name,
                thread_id: envelope.thread_id.clone(),
                definition_ref: envelope.resolution().root.resolved_ref.clone(),
                root_raw_content_digest: envelope.resolution().root.raw_content_digest.clone(),
                effective_definition_digest: envelope.effective_definition_digest().to_string(),
                hooks,
                outputs: bootstrap_output.config.outputs,
                return_nudge: bootstrap_output.config.return_nudge,
                plan: bootstrap_output.config.plan,
                delegates: bootstrap_output.config.delegates.clone(),
                tool_requirement: bootstrap_output.config.tool_requirement.clone(),
                continuation: bootstrap_output.config.continuation,
                context_threshold_ratio: bootstrap_output
                    .config
                    .continuation_runtime
                    .context_threshold_ratio,
                sampling,
                reasoning,
            },
        )?
    } else {
        // Fresh launch: render the opening stimulus and record the launch as
        // one batch (frame, context, stimulus, context) so a later turn can
        // fold it from the chain and the record reads in the order the model
        // was given it.
        let rendered_prompt = render_stimulus(
            &bootstrap_output.config.user_prompt,
            &envelope.request.inputs,
            envelope.request.scheduled_fire.as_ref(),
            bootstrap_output.config.provider_effects_recorded,
        )?;
        let inputs = launch_records::launch_inputs(
            bootstrap_output.config.context_before.as_deref(),
            &rendered_prompt,
            bootstrap_output.config.context_after.as_deref(),
        );
        callback
            .emit_launch_records(Some(&launch_frame), &inputs, &launch_key)
            .await?;
        let messages = launch_records::messages_of(&inputs);

        runner::Runner::new(runner::RunnerConfig {
            messages,
            tools: bootstrap_output.config.tools,
            argument_schemas: bootstrap_output.config.argument_schemas,
            system_prompt: bootstrap_output.config.system_prompt,
            harness,
            budget,
            callback,
            context_window,
            provider_config: provider,
            provider_id,
            provider_effects_recorded: bootstrap_output.config.provider_effects_recorded,
            matched_profile,
            config_hash,
            financial_authority,
            accounting_scope,
            execution,
            model_name,
            thread_id: envelope.thread_id.clone(),
            definition_ref: envelope.resolution().root.resolved_ref.clone(),
            root_raw_content_digest: envelope.resolution().root.raw_content_digest.clone(),
            effective_definition_digest: envelope.effective_definition_digest().to_string(),
            hooks,
            outputs: bootstrap_output.config.outputs,
            return_nudge: bootstrap_output.config.return_nudge,
            plan: bootstrap_output.config.plan,
            delegates: bootstrap_output.config.delegates.clone(),
            tool_requirement: bootstrap_output.config.tool_requirement.clone(),
            continuation: bootstrap_output.config.continuation,
            context_threshold_ratio: bootstrap_output
                .config
                .continuation_runtime
                .context_threshold_ratio,
            sampling,
            reasoning,
        })
    };
    runner_inst.set_compaction(compaction_policy);
    runner_inst.set_chain_depth_limit(chain_depth_limit);
    runner_inst.run().await
}

#[cfg(test)]
mod tests {
    use super::{follow_up_stimulus, render_stimulus, render_stimulus_with_limits};
    use serde_json::json;

    #[test]
    fn follow_up_stimulus_is_the_input_not_the_opening_template() {
        assert_eq!(
            follow_up_stimulus(&json!({"input": "continue"})).expect("follow-up input"),
            "continue"
        );
        for refused in [
            json!({}),
            json!({"input": 3}),
            json!({"input": "x", "name": "World"}),
            json!("continue"),
        ] {
            assert!(follow_up_stimulus(&refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn rendered_stimulus_appends_only_unreferenced_inputs() {
        let rendered = render_stimulus(
            "Question: ${inputs.question} / ${inputs[\"question\"]}",
            &json!({"question": "why?", "depth": 3}),
            None,
            false,
        )
        .expect("render directive stimulus");

        assert!(rendered.starts_with("Question: why? / why?"));
        assert!(!rendered.contains("\"question\""));
        assert!(rendered.contains("\"depth\":3"));
    }

    #[test]
    fn rendered_stimulus_rejects_dynamic_input_references() {
        let error = render_stimulus(
            "${inputs[inputs.selected]}",
            &json!({"selected": "question", "question": "why?"}),
            None,
            false,
        )
        .expect_err("dynamic input reference must fail");

        assert!(error.to_string().contains("dynamic inputs[...]"));
    }

    #[test]
    fn rendered_stimulus_rejects_non_input_roots() {
        let error = render_stimulus(
            "${state.question}",
            &json!({"question": "why?"}),
            None,
            false,
        )
        .expect_err("non-input root must fail");

        assert!(
            error
                .to_string()
                .contains("only `inputs` and `execution` are allowed")
        );
    }

    #[test]
    fn rendered_stimulus_rejects_removed_input_interpolation() {
        let error = render_stimulus(
            "Question: {input:question}",
            &json!({"question": "why?"}),
            None,
            false,
        )
        .expect_err("removed input interpolation must fail");

        assert!(error.to_string().contains("removed `{input:...}`"));
        assert!(error.to_string().contains("${inputs.name}"));
    }

    #[test]
    fn removed_interpolation_text_inside_expression_string_is_data() {
        let rendered = render_stimulus(r#"${"{input:question}"}"#, &json!({}), None, false)
            .expect("literal expression string");

        assert_eq!(rendered, "{input:question}");
    }

    #[test]
    fn unreferenced_input_appendix_uses_the_evaluation_budget() {
        let limits = ryeos_runtime::EvaluationLimits {
            max_scalar_bytes: 4,
            ..ryeos_runtime::EvaluationLimits::default()
        };

        let error =
            render_stimulus_with_limits("ok", &json!({"x": "too long"}), None, false, &limits)
                .expect_err("oversized unused input must fail within the expression budget");

        assert!(error.to_string().contains("scalar is"));
        assert!(error.to_string().contains("unreferenced_inputs"));
    }

    #[test]
    fn rendered_stimulus_requires_a_string_result() {
        let error = render_stimulus("${inputs.count}", &json!({"count": 3}), None, false)
            .expect_err("whole prompt must produce a string");

        assert!(error.to_string().contains("non-string value"));
    }

    #[test]
    fn rendered_stimulus_exposes_the_typed_scheduled_fire_context() {
        let schedule = ryeos_engine::contracts::ScheduledFireContext::new(
            "campaign.nightly".to_owned(),
            "campaign.nightly@1700000000000".to_owned(),
            1_700_000_000_000,
            1_700_000_000_123,
            "normal".to_owned(),
            "a".repeat(64),
        )
        .unwrap();

        let rendered = render_stimulus(
            "Fire ${execution.schedule.fire_id}",
            &json!({}),
            Some(&schedule),
            false,
        )
        .expect("render scheduled execution context");

        assert_eq!(rendered, "Fire campaign.nightly@1700000000000");
    }

    #[test]
    fn a_durable_directive_prompt_reading_execution_is_refused() {
        let schedule = ryeos_engine::contracts::ScheduledFireContext::new(
            "campaign.nightly".to_owned(),
            "campaign.nightly@1700000000000".to_owned(),
            1_700_000_000_000,
            1_700_000_000_123,
            "normal".to_owned(),
            "a".repeat(64),
        )
        .unwrap();

        for (template, path) in [
            (
                "Fire ${execution.schedule.fire_id}",
                "execution.schedule.fire_id",
            ),
            (
                "At ${execution.schedule.scheduled_at_ms}",
                "execution.schedule.scheduled_at_ms",
            ),
            ("${execution.schedule}", "execution.schedule"),
        ] {
            let error = render_stimulus(template, &json!({}), Some(&schedule), true)
                .expect_err("a durable directive must not read a run-scoped root");
            let message = error.to_string();
            assert!(
                message.contains("durable_directive_reads_run_scoped_root"),
                "{message}"
            );
            assert!(message.contains(&format!("at `{path}`")), "{message}");
        }

        // Inputs stay admitted for a durable directive.
        let rendered = render_stimulus(
            "Question: ${inputs.question}",
            &json!({"question": "why?"}),
            Some(&schedule),
            true,
        )
        .expect("a durable directive may read inputs");
        assert_eq!(rendered, "Question: why?");
    }

    /// A runtime never appends an event type the daemon authors: the daemon
    /// writes lineage, continuation and terminal events itself, and refuses a
    /// runtime append of one. This scans this crate's sources for any runtime
    /// event variant of that set.
    const DAEMON_AUTHORED_VARIANTS: &[&str] = &[
        "ThreadCompleted",
        "ThreadFailed",
        "ThreadKilled",
        "ThreadCancelled",
        "ThreadTimedOut",
        "ThreadContinued",
        "ChildThreadSpawned",
        "ChildThreadSettled",
        "WorkerContinuationAdmitted",
        "EdgeRecorded",
        "AsLaunchedResolution",
        "AsLaunchedRefBindings",
        "RuntimeLaunchFacts",
        "LaunchAugmentationCacheHit",
        "ProcessInputRootSelected",
        "LaunchToolReads",
        "ContinuationRequested",
        "ContinuationAccepted",
        "CommandSubmitted",
        "CommandClaimed",
        "CommandCompleted",
    ];

    fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read source dir") {
            let path = entry.expect("source dir entry").path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_source_names_a_daemon_authored_event_variant() {
        let mut sources = Vec::new();
        rust_sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        assert!(!sources.is_empty());
        for path in sources {
            let body = std::fs::read_to_string(&path).expect("read source");
            for variant in DAEMON_AUTHORED_VARIANTS {
                let needle = format!("RuntimeEventType::{variant}");
                assert!(
                    !body.contains(&needle),
                    "{} names `{needle}`, an event type the daemon authors",
                    path.display()
                );
            }
        }
    }
}
