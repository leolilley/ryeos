//! Timer loop — the core scheduler.
//!
//! A `tokio::spawn` background task that sleeps until the next fire,
//! dispatches work, and listens for completion events.
//!
//! Dispatch is DETACHED: `dispatch_fire` claims the fire and records it
//! `dispatched` synchronously, then spawns the actual item execution
//! and returns. The runtime gate's read guard therefore covers only
//! planning + claim, never job execution — a long-running scheduled
//! job must not stall other schedules' evaluation, `scheduler/register`
//! (write side of the gate), or project apply-snapshot reconciliation.
//! Completion is finalized by the completion hook or the 30s repair
//! sweep, exactly as for any other in-flight fire.

use std::sync::Arc;

use anyhow::Context as _;
use tokio::sync::mpsc;

use super::misfire;
use super::overlap;
use super::planning;
use super::projection;
use super::types::{self, FireRecord, PendingFire, ReloadSignal, ScheduleSpecRecord};
use crate::SchedulerContext;
use ryeos_scheduler_contract::{
    ScheduleAutoPauseReason, ScheduledAuthorityRefusal, ScheduledLaunchRefusal,
};

/// A schedule observed with no boundary left under its lifetime bounds: its
/// id, the exact generation observed, and the bound that ended it.
type ExhaustedSchedule = (String, String, ScheduleAutoPauseReason);

/// Start the timer loop. Call after listeners are bound.
pub async fn run<Ctx, Shutdown>(
    ctx: Arc<Ctx>,
    mut reload: mpsc::Receiver<ReloadSignal>,
    shutdown: Shutdown,
) -> anyhow::Result<()>
where
    Ctx: SchedulerContext,
    Shutdown: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let mut specs = Vec::new();
    let mut last_repair = lillux::time::timestamp_millis();

    tracing::info!(count = specs.len(), "scheduler: timer loop started");

    loop {
        let (sleep_duration, exhausted) = {
            let runtime_gate = ctx.scheduler_runtime_gate();
            let Ok(_runtime_guard) = runtime_gate.try_read_owned() else {
                tracing::debug!("scheduler: runtime mutation in progress; timer cycle paused");
                tokio::select! {
                    _ = &mut shutdown => return Ok(()),
                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    Some(signal) = reload.recv() => {
                        if let Some(request) = signal.run_now {
                            request.answer(Ok(types::RunNowOutcome::RuntimeBusy));
                        }
                    }
                }
                continue;
            };

            if !ctx
                .scheduler_db()
                .fire_projection_is_current()
                .context("scheduler fire projection validity check failed")?
            {
                anyhow::bail!("scheduler fire projection became incomplete after daemon readiness");
            }
            ctx.ensure_dispatch_available()?;

            specs = load_specs(&ctx)?;
            let now = lillux::time::timestamp_millis();

            // Periodic repair sweep: every 30 seconds, finalize stale dispatched fires
            if now - last_repair >= 30_000 {
                repair_stale_fires(&ctx).await?;
                last_repair = now;
            }

            // Collect all specs that are due right now using the same planner
            // consumed by diagnostics and recovery.
            let mut due_specs = Vec::new();
            for spec in &specs {
                if spec_is_due(spec, &ctx, now)? {
                    due_specs.push(spec.clone());
                }
            }

            // Process each due spec sequentially (ordering matters for overlap)
            for spec in &due_specs {
                process_spec(spec, &ctx).await?;
            }

            // Reload for next iteration
            specs = load_specs(&ctx)?;

            let now = lillux::time::timestamp_millis();
            let next_fire = compute_soonest_fire(&specs, &ctx, now)?;
            let exhausted = lifetime_exhausted_specs(&specs, ctx.as_ref(), now)?;

            let sleep_duration = match next_fire {
                Some(at) if at > now => std::time::Duration::from_millis((at - now) as u64),
                _ => std::time::Duration::from_secs(1),
            };
            (sleep_duration, exhausted)
        };

        // The pause write takes the scheduler mutation gate, so it runs only
        // after this cycle's read guard is released.
        if pause_lifetime_exhausted(ctx.as_ref(), &exhausted).await {
            continue;
        }

        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(sleep_duration) => {}
            Some(signal) = reload.recv() => {
                tracing::debug!("scheduler: reload requested");
                if let Some(request) = signal.run_now {
                    serve_run_now(&ctx, signal.schedule_id.as_deref(), &request).await;
                }
                continue;
            }
        }
    }
}

/// Answer one run-now request from the timer loop, which owns dispatch.
async fn serve_run_now<Ctx: SchedulerContext>(
    ctx: &Arc<Ctx>,
    schedule_id: Option<&str>,
    request: &types::RunNowRequest,
) {
    let outcome = async {
        let schedule_id = schedule_id.context("run-now names no schedule")?;
        let spec = ctx
            .scheduler_db()
            .get_spec(schedule_id)?
            .with_context(|| format!("schedule {schedule_id} is not registered"))?;
        run_now(ctx, &spec).await
    }
    .await
    .map_err(|error| format!("{error:#}"));
    request.answer(outcome);
}

/// Fire one schedule now, at its owner's request, through the same
/// `dispatch_fire` every timed fire takes: the same claim, the same live
/// authority revalidation, the same launch refusals. The fire is recorded with
/// `trigger_reason` `manual`, which the planner, the cursor and fire
/// retention's watermark never read, so the schedule's own boundaries,
/// `max_fires` and next fire are unchanged. The overlap policy applies as it
/// does to a timed fire. An authority that cannot hold is refused before the
/// claim: no fire row, no auto-pause.
pub async fn run_now<Ctx: SchedulerContext>(
    ctx: &Arc<Ctx>,
    spec: &ScheduleSpecRecord,
) -> anyhow::Result<types::RunNowOutcome> {
    run_now_at(ctx, spec, lillux::time::timestamp_millis()).await
}

/// [`run_now`] at a given instant, so the claim's id is testable.
async fn run_now_at<Ctx: SchedulerContext>(
    ctx: &Arc<Ctx>,
    spec: &ScheduleSpecRecord,
    now: i64,
) -> anyhow::Result<types::RunNowOutcome> {
    use types::RunNowOutcome;
    if !spec.enabled {
        return Ok(RunNowOutcome::Paused);
    }
    if !overlap::check_overlap(spec, ctx.as_ref()).await? {
        return Ok(RunNowOutcome::OverlapSkip);
    }
    if let Err(error) = ctx.precheck_scheduled_authority(spec).await {
        return match ScheduledAuthorityRefusal::find(&error) {
            Some(refusal) => Ok(RunNowOutcome::AuthorityRefused {
                outcome: refusal.kind.fire_outcome().to_owned(),
            }),
            None => Err(error.context("check the schedule's authority before a manual fire")),
        };
    }
    let fire_id = types::manual_fire_id(&spec.schedule_id, now);
    let thread_id = types::thread_id_from_fire(&fire_id);
    Ok(
        match dispatch_fire(
            ctx,
            &fire_id,
            spec,
            now,
            ryeos_state::gc::retention::MANUAL_TRIGGER_REASON,
            false,
        )
        .await?
        {
            FireDispatchOutcome::Enqueued => RunNowOutcome::Dispatched { fire_id, thread_id },
            FireDispatchOutcome::AlreadyClaimed | FireDispatchOutcome::AlreadyClassified => {
                RunNowOutcome::Collision
            }
            FireDispatchOutcome::ShuttingDown => RunNowOutcome::ShuttingDown,
            FireDispatchOutcome::ClassifiedFailure => {
                let outcome = ctx
                    .scheduler_db()
                    .get_fire(&fire_id)?
                    .and_then(|fire| fire.outcome)
                    .unwrap_or_else(|| "not_recorded".to_owned());
                RunNowOutcome::Refused { fire_id, outcome }
            }
        },
    )
}

/// Repair sweep: finalize dispatched fires whose threads have completed.
/// Catches cases where the finalize hook failed or the daemon crashed.
async fn repair_stale_fires<Ctx: SchedulerContext>(ctx: &Ctx) -> anyhow::Result<()> {
    let db = ctx.scheduler_db();
    let stale = db
        .find_stale_dispatched_fires(30)
        .context("scheduler repair sweep failed to query stale fires")?;

    for fire in &stale {
        fire.validate()
            .with_context(|| format!("invalid stale scheduler fire {}", fire.fire_id))?;
        if let Some(ref thread_id) = fire.thread_id {
            match ctx
                .get_thread_status(thread_id)
                .with_context(|| format!("inspect thread {thread_id} for stale scheduler fire"))?
            {
                Some(status) => {
                    if crate::thread_status_is_terminal(&status) {
                        let fire_status = crate::fire_status_for_thread_status(&status);
                        let result_outcome = if fire_status == "completed" {
                            ctx.get_thread_result_outcome(thread_id).with_context(|| {
                                format!(
                                    "inspect completed thread result for scheduler fire {}",
                                    fire.fire_id
                                )
                            })?
                        } else {
                            None
                        };
                        let outcome = crate::fire_outcome_for_terminal(
                            &status,
                            result_outcome.as_ref(),
                            None,
                        );
                        let now = lillux::time::timestamp_millis();
                        let rec = FireRecord {
                            status: fire_status.to_string(),
                            outcome: Some(outcome.clone()),
                            completed_at: Some(now),
                            ..fire.clone()
                        };
                        let app_root = ctx.app_root().to_path_buf();
                        let db = ctx.scheduler_db();
                        let fire_id_owned = fire.fire_id.clone();
                        tokio::task::spawn_blocking(move || {
                            projection::persist_fire_snapshot(&app_root, &db, &rec).with_context(
                                || format!("finalize stale scheduler fire {fire_id_owned}"),
                            )
                        })
                        .await
                        .context("scheduler repair persistence task stopped")??;
                        tracing::info!(
                            fire_id = %fire.fire_id,
                            thread_id = %thread_id,
                            thread_status = %status,
                            fire_status,
                            fire_outcome = %outcome,
                            "scheduler: repair sweep finalized stale fire"
                        );
                    }
                }
                None => {
                    // Thread gone — mark as failed
                    let now = lillux::time::timestamp_millis();
                    let rec = FireRecord {
                        status: "failed".to_string(),
                        outcome: Some("thread_lost".to_string()),
                        completed_at: Some(now),
                        ..fire.clone()
                    };
                    let app_root = ctx.app_root().to_path_buf();
                    let db = ctx.scheduler_db();
                    let fire_id_owned = fire.fire_id.clone();
                    tokio::task::spawn_blocking(move || {
                        projection::persist_fire_snapshot(&app_root, &db, &rec).with_context(|| {
                            format!("classify lost thread for scheduler fire {fire_id_owned}")
                        })
                    })
                    .await
                    .context("scheduler lost-thread persistence task stopped")??;
                }
            }
        }
    }
    Ok(())
}

fn load_specs<Ctx: SchedulerContext>(ctx: &Arc<Ctx>) -> anyhow::Result<Vec<ScheduleSpecRecord>> {
    let specs = ctx
        .scheduler_db()
        .load_enabled_specs()
        .context("scheduler failed to load enabled specs")?;
    for spec in &specs {
        types::validate_schedule_spec_record(spec).with_context(|| {
            format!(
                "scheduler projection contains invalid spec {}",
                spec.schedule_id
            )
        })?;
    }
    Ok(specs)
}

/// Schedules whose signed lifetime bounds admit no further boundary.
fn lifetime_exhausted_specs<Ctx: SchedulerContext>(
    specs: &[ScheduleSpecRecord],
    ctx: &Ctx,
    now: i64,
) -> anyhow::Result<Vec<ExhaustedSchedule>> {
    let db = ctx.scheduler_db();
    let mut exhausted = Vec::new();
    for spec in specs {
        if spec.execution.max_fires.is_none() && spec.execution.expires_at.is_none() {
            continue;
        }
        let last_fire = db
            .get_last_fire(&spec.schedule_id)
            .with_context(|| format!("query lifetime boundary for {}", spec.schedule_id))?;
        if let Some(fire) = &last_fire {
            fire.validate()
                .with_context(|| format!("invalid last fire for schedule {}", spec.schedule_id))?;
        }
        if let Some(reason) =
            planning::plan_schedule(spec, last_fire.as_ref(), now).lifetime_exhausted
        {
            exhausted.push((spec.schedule_id.clone(), spec.spec_hash.clone(), reason));
        }
    }
    Ok(exhausted)
}

/// Pause every schedule whose lifetime is exhausted. A refused or failed
/// pause is logged and judged again on the next pass; it never stops the
/// timer. Returns whether any schedule was paused.
async fn pause_lifetime_exhausted<Ctx: SchedulerContext>(
    ctx: &Ctx,
    exhausted: &[ExhaustedSchedule],
) -> bool {
    let mut paused_any = false;
    for (schedule_id, spec_hash, reason) in exhausted {
        match ctx
            .auto_pause_schedule(schedule_id, spec_hash, *reason)
            .await
        {
            Ok(true) => {
                paused_any = true;
                tracing::info!(
                    schedule_id = %schedule_id,
                    reason = %reason,
                    "scheduler: schedule lifetime reached; schedule paused"
                );
            }
            Ok(false) => {}
            Err(error) => tracing::error!(
                schedule_id = %schedule_id,
                reason = %reason,
                error = %format!("{error:#}"),
                "scheduler: schedule lifetime reached but the pause write failed"
            ),
        }
    }
    paused_any
}

/// Check if a spec is due using the shared planner.
fn spec_is_due<Ctx: SchedulerContext>(
    spec: &ScheduleSpecRecord,
    ctx: &Ctx,
    now: i64,
) -> anyhow::Result<bool> {
    let db = ctx.scheduler_db();
    let last_fire = db
        .get_last_fire(&spec.schedule_id)
        .with_context(|| format!("query last fire for schedule {}", spec.schedule_id))?;
    if let Some(fire) = &last_fire {
        fire.validate()
            .with_context(|| format!("invalid last fire for schedule {}", spec.schedule_id))?;
    }

    Ok(planning::plan_schedule(spec, last_fire.as_ref(), now)
        .current_due_at
        .is_some())
}

fn compute_soonest_fire<Ctx: SchedulerContext>(
    specs: &[ScheduleSpecRecord],
    ctx: &Ctx,
    now: i64,
) -> anyhow::Result<Option<i64>> {
    let db = ctx.scheduler_db();
    let mut soonest = None;
    for spec in specs {
        let last_fire = db
            .get_last_fire(&spec.schedule_id)
            .with_context(|| format!("query next fire boundary for {}", spec.schedule_id))?;
        if let Some(fire) = &last_fire {
            fire.validate()
                .with_context(|| format!("invalid last fire for schedule {}", spec.schedule_id))?;
        }
        let plan = planning::plan_schedule(spec, last_fire.as_ref(), now);
        if let Some(candidate) = plan.current_due_at.or(plan.next_fire_at) {
            soonest = Some(soonest.map_or(candidate, |current: i64| current.min(candidate)));
        }
    }
    Ok(soonest)
}

async fn process_spec<Ctx: SchedulerContext>(
    spec: &ScheduleSpecRecord,
    ctx: &Arc<Ctx>,
) -> anyhow::Result<()> {
    let now = lillux::time::timestamp_millis();

    // Get last fire for this schedule to compute scheduled_at
    let db = ctx.scheduler_db();
    let last_fire = db
        .get_last_fire(&spec.schedule_id)
        .with_context(|| format!("query dispatch boundary for schedule {}", spec.schedule_id))?;
    if let Some(fire) = &last_fire {
        fire.validate()
            .with_context(|| format!("invalid dispatch boundary for {}", spec.schedule_id))?;
    }

    let plan = planning::plan_schedule(spec, last_fire.as_ref(), now);
    let scheduled_at = match plan.current_due_at {
        Some(at) => at,
        None => return Ok(()),
    };

    let fid = types::fire_id(&spec.schedule_id, scheduled_at);

    // ── Misfire evaluation ───────────────────────────────────
    // Only dispatch the current due boundary normally while it is within
    // grace. Once it is beyond grace, include it in misfire policy
    // evaluation instead of also dispatching it as a normal fire.
    let current_within_grace = plan.current_due_within_grace.unwrap_or(false);
    let misfire_horizon = plan.misfire_horizon_exclusive.unwrap_or(now);
    let misfire_fires =
        misfire::evaluate_misfires_before(spec, ctx.as_ref(), misfire_horizon, now).await?;

    // ── Build one ordered fire list (chronological) ──────────
    // Each fire gets its own overlap check before dispatch.
    let mut all_fires: Vec<PendingFire> = misfire_fires;
    if current_within_grace {
        all_fires.push(PendingFire {
            fire_id: fid,
            scheduled_at,
            reason: "normal",
        });
    }
    all_fires.sort_by_key(|f| f.scheduled_at);

    // ── Process each fire with overlap check ─────────────────
    for pending in all_fires {
        let overlap_ok = overlap::check_overlap(spec, ctx.as_ref()).await?;
        if !overlap_ok {
            // Skip this fire and all subsequent fires
            record_skip(
                ctx.as_ref(),
                &pending.fire_id,
                spec,
                pending.scheduled_at,
                "overlap_policy_skip",
            )
            .await?;
            break; // stop processing this batch, later fires reappear next tick
        }
        let outcome = dispatch_fire(
            ctx,
            &pending.fire_id,
            spec,
            pending.scheduled_at,
            pending.reason,
            false,
        )
        .await
        .with_context(|| format!("admit scheduler fire {}", pending.fire_id))?;
        if outcome == FireDispatchOutcome::ShuttingDown {
            // Shutdown owns the rest: the timer's own stop signal ends the loop.
            break;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FireDispatchOutcome {
    Enqueued,
    AlreadyClaimed,
    AlreadyClassified,
    ClassifiedFailure,
    /// Shutdown had closed the daemon's task tracker, so nothing was written
    /// and nothing was started.
    ShuttingDown,
}

pub async fn dispatch_fire<Ctx: SchedulerContext>(
    ctx: &Arc<Ctx>,
    fire_id: &str,
    spec: &ScheduleSpecRecord,
    scheduled_at: i64,
    trigger_reason: &str,
    skip_claim: bool,
) -> anyhow::Result<FireDispatchOutcome> {
    ctx.ensure_dispatch_available()?;
    types::validate_schedule_spec_record(spec)?;
    // The place is held before the fire is written: a refusal leaves nothing
    // durable, and shutdown waits for the place before it closes the database.
    let Ok(dispatch_task) = ctx.reserve_dispatch_task() else {
        return Ok(FireDispatchOutcome::ShuttingDown);
    };
    let thread_id = types::thread_id_from_fire(fire_id);
    let mut reserved = if skip_claim {
        ctx.scheduler_db()
            .get_fire(fire_id)?
            .with_context(|| format!("recovery fire {fire_id} disappeared"))?
    } else {
        let reserved_at = lillux::time::timestamp_millis();
        let record = FireRecord {
            fire_id: fire_id.to_string(),
            schedule_id: spec.schedule_id.clone(),
            scheduled_at,
            reserved_at,
            dispatched_at: None,
            completed_at: None,
            thread_id: Some(thread_id.clone()),
            status: "reserved".to_string(),
            trigger_reason: trigger_reason.to_string(),
            outcome: None,
            signer_fingerprint: spec.signer_fingerprint.clone(),
            schedule_spec_hash: spec.spec_hash.clone(),
            project_authority: None,
            admitted_capsule_hash: None,
        };
        let app_root = ctx.app_root().to_path_buf();
        let db = ctx.scheduler_db();
        let claimed = tokio::task::spawn_blocking({
            let record = record.clone();
            move || projection::claim_fire_snapshot(&app_root, &db, &record)
        })
        .await
        .context("scheduler fire reservation task stopped")??;
        if !claimed {
            return Ok(FireDispatchOutcome::AlreadyClaimed);
        }
        record
    };
    if reserved.thread_id.as_deref() != Some(thread_id.as_str()) {
        anyhow::bail!("recovery fire {fire_id} has non-deterministic thread identity");
    }
    if reserved.schedule_spec_hash != spec.spec_hash {
        let now = lillux::time::timestamp_millis();
        reserved.status = "failed".to_string();
        reserved.completed_at = Some(now.max(reserved.reserved_at));
        reserved.outcome = Some("schedule_spec_changed_before_admission".to_string());
        let db = ctx.scheduler_db();
        let app_root = ctx.app_root().to_path_buf();
        tokio::task::spawn_blocking(move || {
            projection::persist_fire_snapshot(&app_root, &db, &reserved)
        })
        .await
        .context("scheduler stale-spec settlement task stopped")??;
        return Ok(FireDispatchOutcome::ClassifiedFailure);
    }
    reserved.validate()?;
    let fire_context = ryeos_engine::contracts::ScheduledFireContext::new(
        reserved.schedule_id.clone(),
        reserved.fire_id.clone(),
        reserved.scheduled_at,
        reserved.reserved_at,
        reserved.trigger_reason.clone(),
        reserved.schedule_spec_hash.clone(),
    )?
    .with_limits(spec.execution.limits.clone())?;

    let ctx = Arc::clone(ctx);
    let spec = spec.clone();
    let fire_id = fire_id.to_string();
    dispatch_task.spawn(async move {
        if !ctx.wait_for_recovery_execution_release().await {
            tracing::info!(
                fire_id = %fire_id,
                thread_id = %thread_id,
                "abandoned recovered scheduler dispatch after startup cancellation"
            );
            return;
        }
        let mut current = reserved;
        let outcome = async {
            let project_authority = match current.project_authority.clone() {
                Some(authority) => authority,
                None => {
                    let binding = ctx
                        .bind_scheduled_project_authority(&spec, &fire_context, &thread_id)
                        .await?;
                    if matches!(
                        &binding.authority,
                        ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration { .. }
                    ) && binding.pending_publication.is_none()
                    {
                        anyhow::bail!("scheduled pinned selection has no staged CAS reachability");
                    }
                    let authority = binding.authority;
                    let bound = FireRecord {
                        project_authority: Some(authority.clone()),
                        ..current.clone()
                    };
                    let app_root = ctx.app_root().to_path_buf();
                    let db = ctx.scheduler_db();
                    tokio::task::spawn_blocking(move || {
                        projection::persist_fire_snapshot(&app_root, &db, &bound)?;
                        // The fire is now an operational GC root. Keep the
                        // selected generation's temporary roots until both
                        // its projection and journal publication are durable.
                        if let Some(publication) = binding.pending_publication {
                            publication.publish()?;
                        }
                        Ok::<_, anyhow::Error>(())
                    })
                    .await
                    .context("scheduler project-binding persistence task stopped")??;
                    current.project_authority = Some(authority.clone());
                    authority
                }
            };
            let receipt = ctx
                .dispatch_scheduled_item(&spec, &fire_context, &thread_id, &project_authority)
                .await?;
            if receipt.thread_id != thread_id {
                anyhow::bail!("scheduler launch handoff changed deterministic thread identity");
            }
            let dispatched_at = lillux::time::timestamp_millis();
            let dispatched = FireRecord {
                status: "dispatched".to_string(),
                dispatched_at: Some(dispatched_at),
                admitted_capsule_hash: Some(receipt.admitted_capsule_hash),
                ..current.clone()
            };
            let app_root = ctx.app_root().to_path_buf();
            let db = ctx.scheduler_db();
            let fire_id_for_handoff = fire_id.clone();
            tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                let latest = db
                    .get_fire(&fire_id_for_handoff)?
                    .with_context(|| format!("scheduler fire {fire_id_for_handoff} disappeared"))?;
                match latest.status.as_str() {
                    "reserved" => {
                        projection::persist_fire_snapshot(&app_root, &db, &dispatched)?;
                    }
                    "dispatched" => {
                        if latest.project_authority != dispatched.project_authority
                            || latest.admitted_capsule_hash != dispatched.admitted_capsule_hash
                        {
                            anyhow::bail!(
                                "scheduler dispatch handoff disagrees with an already-recorded launch"
                            );
                        }
                    }
                    "completed" | "failed" | "cancelled" => {
                        if latest.project_authority != dispatched.project_authority
                            || latest.admitted_capsule_hash != dispatched.admitted_capsule_hash
                        {
                            anyhow::bail!(
                                "scheduler terminal fire disagrees with its launch handoff"
                            );
                        }
                    }
                    status => anyhow::bail!(
                        "scheduler dispatch handoff observed incompatible fire status {status}"
                    ),
                }
                Ok(())
            })
            .await
            .context("scheduler dispatch-handoff persistence task stopped")??;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        match outcome {
            Ok(()) => {
                tracing::info!(
                    fire_id = %fire_id,
                    thread_id = %thread_id,
                    trigger = %fire_context.trigger_reason,
                    schedule_id = %spec.schedule_id,
                    "schedule root admitted and handed off"
                );
            }
            Err(err) => {
                // A refusal of the schedule's retained authority is typed: the
                // fire records it as its own outcome, and the schedule pauses.
                // A launch refusal the owner cures records its fixed code and
                // leaves the schedule running.
                let refusal = ScheduledAuthorityRefusal::find(&err).cloned();
                let failure_outcome = refusal
                    .as_ref()
                    .map(|refusal| refusal.kind.fire_outcome())
                    .or_else(|| {
                        ScheduledLaunchRefusal::find(&err).map(ScheduledLaunchRefusal::code)
                    })
                    .unwrap_or("dispatch_failed")
                    .to_string();
                {
                    let _runtime_guard = ctx.scheduler_runtime_gate().read_owned().await;
                    let db = ctx.scheduler_db();
                    let app_root = ctx.app_root().to_path_buf();
                    let fire_id_log = fire_id.clone();
                    let join_fire_id = fire_id.clone();
                    tokio::task::spawn_blocking(move || {
                        let latest = match db.get_fire(&fire_id_log) {
                            Ok(Some(record)) => record,
                            Ok(None) => current,
                            Err(error) => {
                                tracing::error!(fire_id = %fire_id_log, error = %format!("{error:#}"),
                                    "dispatch failure: failed to reload fire record");
                                return;
                            }
                        };
                        if matches!(
                            latest.status.as_str(),
                            "completed" | "failed" | "cancelled" | "skipped"
                        ) {
                            return;
                        }
                        let completed_at = lillux::time::timestamp_millis();
                        let settlement_anchor =
                            latest.dispatched_at.unwrap_or(latest.reserved_at);
                        let fail_rec = FireRecord {
                            status: "failed".to_string(),
                            completed_at: Some(completed_at.max(settlement_anchor)),
                            outcome: Some(failure_outcome),
                            ..latest
                        };
                        if let Err(error) =
                            projection::persist_fire_snapshot(&app_root, &db, &fail_rec)
                        {
                            tracing::error!(fire_id = %fail_rec.fire_id, %error,
                                "dispatch failure: failed to persist fire record");
                        }
                    }).await.unwrap_or_else(|e| {
                        tracing::error!(fire_id = %join_fire_id, error = %e, "spawn_blocking task panicked or was cancelled (failure persist)");
                    });
                }

                tracing::error!(
                    fire_id = %fire_id,
                    schedule_id = %spec.schedule_id,
                    error = %err,
                    "schedule dispatch failed"
                );

                // The first refusal pauses the schedule, through the same
                // signed write an operator pause uses, so later boundaries
                // stop failing one by one. The fire record and
                // `scheduler.explain` carry why. The runtime gate is released
                // above; the pause takes the mutation gate itself.
                if let Some(refusal) = refusal {
                    let reason = refusal.kind.pause_reason();
                    match ctx
                        .auto_pause_schedule(&spec.schedule_id, &spec.spec_hash, reason)
                        .await
                    {
                        Ok(paused) => tracing::warn!(
                            fire_id = %fire_id,
                            schedule_id = %spec.schedule_id,
                            refusal = %refusal.kind,
                            detail = %refusal.detail,
                            paused,
                            "scheduler: schedule authority refused; schedule paused"
                        ),
                        Err(error) => tracing::error!(
                            fire_id = %fire_id,
                            schedule_id = %spec.schedule_id,
                            refusal = %refusal.kind,
                            error = %format!("{error:#}"),
                            "scheduler: schedule authority refused but the pause write failed"
                        ),
                    }
                }
            }
        }
    });
    Ok(FireDispatchOutcome::Enqueued)
}

/// Dispatch a recovery fire (from reconciler).
/// Uses reclaim path instead of claim to handle fires already persisted in DB.
pub async fn dispatch_recovery_fire<Ctx: SchedulerContext>(
    ctx: Arc<Ctx>,
    intent: super::reconcile::ResumeIntent,
) -> anyhow::Result<FireDispatchOutcome> {
    let runtime_guard = ctx.scheduler_runtime_gate().read_owned().await;

    let outcome = dispatch_recovery_fire_inner(ctx, intent).await;
    drop(runtime_guard);
    outcome
}

/// Persist and enqueue one recovery fire while the daemon still owns the
/// scheduler startup gate's exclusive side. Requiring the owned write guard by
/// reference makes the pre-Ready call site explicit and avoids attempting to
/// reacquire this same gate through [`dispatch_recovery_fire`].
pub async fn dispatch_recovery_fire_under_startup_guard<Ctx: SchedulerContext>(
    ctx: Arc<Ctx>,
    intent: super::reconcile::ResumeIntent,
    _startup_guard: &tokio::sync::OwnedRwLockWriteGuard<()>,
) -> anyhow::Result<FireDispatchOutcome> {
    dispatch_recovery_fire_inner(ctx, intent).await
}

async fn dispatch_recovery_fire_inner<Ctx: SchedulerContext>(
    ctx: Arc<Ctx>,
    intent: super::reconcile::ResumeIntent,
) -> anyhow::Result<FireDispatchOutcome> {
    ctx.ensure_dispatch_available()?;
    if matches!(intent.kind, super::reconcile::ResumeIntentKind::DispatchNew) {
        return recovered_dispatch(
            dispatch_fire(
                &ctx,
                &intent.fire_id,
                &intent.spec,
                intent.scheduled_at,
                intent.trigger_reason,
                false,
            )
            .await?,
            &intent.fire_id,
        );
    }

    // Attempt to reclaim the fire for redispatch.
    // This handles the case where fire was persisted but thread was never created.
    let fire_id = intent.fire_id.clone();
    let db = ctx.scheduler_db();
    let app_root = ctx.app_root().to_path_buf();
    let can_reclaim = tokio::task::spawn_blocking(move || {
        projection::reclaim_fire_snapshot(&app_root, &db, &fire_id)
    })
    .await
    .context("scheduler fire-reclaim task stopped")??;

    if !can_reclaim {
        let record = ctx.scheduler_db().get_fire(&intent.fire_id)?;
        if record.as_ref().is_some_and(|record| {
            matches!(
                record.status.as_str(),
                "completed" | "failed" | "cancelled" | "skipped"
            )
        }) {
            return Ok(FireDispatchOutcome::AlreadyClassified);
        }
        anyhow::bail!(
            "recovered fire {} could neither be reclaimed nor shown terminal",
            intent.fire_id
        );
    }

    recovered_dispatch(
        dispatch_fire(
            &ctx,
            &intent.fire_id,
            &intent.spec,
            intent.scheduled_at,
            intent.trigger_reason,
            true,
        )
        .await?,
        &intent.fire_id,
    )
}

/// Startup recovery runs while the daemon's task tracker is open, so a refusal
/// there is a fault, never a shutdown.
fn recovered_dispatch(
    outcome: FireDispatchOutcome,
    fire_id: &str,
) -> anyhow::Result<FireDispatchOutcome> {
    if outcome == FireDispatchOutcome::ShuttingDown {
        anyhow::bail!("recovered fire {fire_id} was refused a dispatch place during startup");
    }
    Ok(outcome)
}

async fn record_skip<Ctx: SchedulerContext>(
    ctx: &Ctx,
    fire_id: &str,
    spec: &ScheduleSpecRecord,
    scheduled_at: i64,
    reason: &str,
) -> anyhow::Result<()> {
    let now = lillux::time::timestamp_millis();

    let app_root = ctx.app_root().to_path_buf();
    let rec = FireRecord {
        fire_id: fire_id.to_string(),
        schedule_id: spec.schedule_id.clone(),
        scheduled_at,
        reserved_at: now,
        dispatched_at: None,
        completed_at: Some(now),
        thread_id: None,
        status: "skipped".to_string(),
        trigger_reason: reason.to_string(),
        outcome: Some(reason.to_string()),
        signer_fingerprint: spec.signer_fingerprint.clone(),
        schedule_spec_hash: spec.spec_hash.clone(),
        project_authority: None,
        admitted_capsule_hash: None,
    };
    {
        let db = ctx.scheduler_db();
        let fire_id_owned = fire_id.to_string();
        tokio::task::spawn_blocking(move || {
            projection::persist_fire_snapshot(&app_root, &db, &rec)
                .with_context(|| format!("persist skipped scheduler fire {fire_id_owned}"))
        })
        .await
        .context("scheduler skip persistence task stopped")??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ThreadResultOutcome;
    use ryeos_engine::trust::TrustStore;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::sync::RwLock;

    struct MockContext {
        app_root: TempDir,
        db: Arc<crate::db::SchedulerDb>,
        gate: Arc<RwLock<()>>,
        trust: TrustStore,
        statuses: Mutex<HashMap<String, String>>,
        outcomes: Mutex<HashMap<String, ThreadResultOutcome>>,
        selected_binding: Mutex<Option<crate::ScheduledProjectBinding>>,
        binding_selected: tokio::sync::Notify,
        binding_release: tokio::sync::Notify,
        /// When true, `dispatch_scheduled_item` signals `dispatch_started`
        /// then parks on `dispatch_release` — simulating a long-running
        /// scheduled job for detachment tests.
        hang_dispatch: std::sync::atomic::AtomicBool,
        dispatch_started: Arc<tokio::sync::Notify>,
        dispatch_release: Arc<tokio::sync::Notify>,
        auto_pauses: Mutex<Vec<ExhaustedSchedule>>,
        /// When set, project binding refuses as revalidation would.
        refuse_authority: Mutex<Option<ryeos_scheduler_contract::ScheduledAuthorityRefusalKind>>,
        refuse_launch: Mutex<Option<&'static str>>,
        /// Thread ids `dispatch_scheduled_item` was asked to launch.
        dispatched: Mutex<Vec<String>>,
        /// The places held for detached dispatches, joined by a test the way
        /// the daemon's shutdown joins its task tracker.
        places: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
        places_closed: Arc<std::sync::atomic::AtomicBool>,
        /// When true, `dispatch_scheduled_item` signals `dispatch_started`,
        /// waits on `dispatch_release`, then fails as an unknown kind does.
        park_then_fail: std::sync::atomic::AtomicBool,
    }

    impl MockContext {
        /// Close admission to new places and wait for every held one, as the
        /// daemon's shutdown does before it closes the database.
        async fn close_and_join_places(&self) {
            self.places_closed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let held = std::mem::take(&mut *self.places.lock().unwrap());
            for place in held {
                place.await.expect("a held dispatch place must not panic");
            }
        }

        fn new(db: Arc<crate::db::SchedulerDb>) -> Self {
            let app_root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(app_root.path().join(ryeos_engine::AI_DIR).join("state"))
                .unwrap();
            Self {
                app_root,
                db,
                gate: Arc::new(RwLock::new(())),
                trust: TrustStore::empty(),
                statuses: Mutex::new(HashMap::new()),
                outcomes: Mutex::new(HashMap::new()),
                selected_binding: Mutex::new(None),
                binding_selected: tokio::sync::Notify::new(),
                binding_release: tokio::sync::Notify::new(),
                hang_dispatch: std::sync::atomic::AtomicBool::new(false),
                dispatch_started: Arc::new(tokio::sync::Notify::new()),
                dispatch_release: Arc::new(tokio::sync::Notify::new()),
                auto_pauses: Mutex::new(Vec::new()),
                refuse_authority: Mutex::new(None),
                refuse_launch: Mutex::new(None),
                dispatched: Mutex::new(Vec::new()),
                places: Arc::new(Mutex::new(Vec::new())),
                places_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                park_then_fail: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl SchedulerContext for MockContext {
        fn app_root(&self) -> &std::path::Path {
            self.app_root.path()
        }

        fn scheduler_db(&self) -> Arc<crate::db::SchedulerDb> {
            self.db.clone()
        }

        fn scheduler_runtime_gate(&self) -> Arc<RwLock<()>> {
            self.gate.clone()
        }

        fn schedule_trust_store(&self) -> &TrustStore {
            &self.trust
        }

        fn schedule_signer_fingerprint(&self) -> &str {
            ""
        }

        fn get_thread_status(&self, thread_id: &str) -> anyhow::Result<Option<String>> {
            Ok(self.statuses.lock().unwrap().get(thread_id).cloned())
        }

        fn get_thread_result_outcome(
            &self,
            thread_id: &str,
        ) -> anyhow::Result<Option<ThreadResultOutcome>> {
            Ok(self.outcomes.lock().unwrap().get(thread_id).cloned())
        }

        fn submit_cancel(&self, _thread_id: &str) -> anyhow::Result<()> {
            Ok(())
        }

        fn reserve_dispatch_task(
            &self,
        ) -> std::result::Result<crate::DispatchTask, crate::DispatchClosed> {
            if self.places_closed.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::DispatchClosed);
            }
            let places = Arc::clone(&self.places);
            Ok(crate::DispatchTask::new(move |dispatch| {
                places.lock().unwrap().push(tokio::spawn(dispatch));
            }))
        }

        async fn precheck_scheduled_authority(
            &self,
            _spec: &ScheduleSpecRecord,
        ) -> anyhow::Result<()> {
            let refusal = *self.refuse_authority.lock().unwrap();
            match refusal {
                Some(kind) => Err(anyhow::Error::new(ScheduledAuthorityRefusal::new(
                    kind,
                    "the pinned grant is gone",
                ))),
                None => Ok(()),
            }
        }

        async fn bind_scheduled_project_authority(
            &self,
            _spec: &ScheduleSpecRecord,
            _fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
            _thread_id: &str,
        ) -> anyhow::Result<crate::ScheduledProjectBinding> {
            if let Some(code) = *self.refuse_launch.lock().unwrap() {
                return Err(anyhow::Error::new(ScheduledLaunchRefusal::new(
                    code,
                    "no active operator binding for manifest abc",
                ))
                .context("admit scheduled launch"));
            }
            let refusal = *self.refuse_authority.lock().unwrap();
            if let Some(kind) = refusal {
                return Err(anyhow::Error::new(ScheduledAuthorityRefusal::new(
                    kind,
                    "the pinned grant is gone",
                ))
                .context("revalidate scheduled delegation"));
            }
            let selected = self.selected_binding.lock().unwrap().take();
            if let Some(binding) = selected {
                self.binding_selected.notify_one();
                self.binding_release.notified().await;
                return Ok(binding);
            }
            Ok(crate::ScheduledProjectBinding {
                authority: ryeos_state::objects::ExecutionProjectAuthority::projectless(
                    ryeos_state::objects::EnvironmentAuthority::None,
                )?,
                pending_publication: None,
            })
        }

        async fn dispatch_scheduled_item(
            &self,
            _spec: &ScheduleSpecRecord,
            _fire: &ryeos_engine::scheduled_fire_context::ScheduledFireContext,
            thread_id: &str,
            _project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
        ) -> anyhow::Result<crate::ScheduledDispatchReceipt> {
            self.dispatched.lock().unwrap().push(thread_id.to_owned());
            if self.hang_dispatch.load(std::sync::atomic::Ordering::SeqCst) {
                self.dispatch_started.notify_one();
            }
            if self
                .park_then_fail
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.dispatch_started.notify_one();
                self.dispatch_release.notified().await;
                anyhow::bail!("schema misconfigured for kind 'directive': unsupported kind");
            }
            Ok(crate::ScheduledDispatchReceipt {
                thread_id: thread_id.to_owned(),
                admitted_capsule_hash: "44".repeat(32),
            })
        }

        async fn auto_pause_schedule(
            &self,
            schedule_id: &str,
            expected_spec_hash: &str,
            reason: ScheduleAutoPauseReason,
        ) -> anyhow::Result<bool> {
            let Some(mut spec) = self.db.get_spec(schedule_id)? else {
                return Ok(false);
            };
            if spec.spec_hash != expected_spec_hash || !spec.enabled {
                return Ok(false);
            }
            self.auto_pauses.lock().unwrap().push((
                schedule_id.to_owned(),
                expected_spec_hash.to_owned(),
                reason,
            ));
            spec.enabled = false;
            self.db.upsert_spec(&spec)?;
            Ok(true)
        }
    }

    /// Wait until every detached fire task has finished and dropped its
    /// context. The store's other aliases live in those contexts, so once
    /// the test's own context drops the store settles with none outliving
    /// the test.
    async fn finish_detached_work(ctx: &Arc<MockContext>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while Arc::strong_count(ctx) > 1 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("detached fire work must finish");
    }

    fn projectless_execution() -> ryeos_scheduler_contract::ScheduleExecution {
        ryeos_scheduler_contract::ScheduleExecution {
            owner: "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                .parse()
                .unwrap(),
            authority: ryeos_scheduler_contract::ScheduleExecutionAuthority::Node {
                principal_id: format!("fp:{}", "33".repeat(32)),
                effective_origin_site_id: "site:test".to_string(),
            },
            capabilities: vec!["ryeos.execute.directive.test".to_string()],
            policy: ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            limits: None,
            max_fires: None,
            expires_at: None,
            sealed_project: None,
        }
    }

    fn make_spec(schedule_id: &str, overlap_policy: &str) -> ScheduleSpecRecord {
        ScheduleSpecRecord {
            schedule_id: schedule_id.to_string(),
            item_ref: "directive:test/job".to_string(),
            ref_bindings: std::collections::BTreeMap::new(),
            params: "{}".to_string(),
            schedule_type: "cron".to_string(),
            expression: "* * * * * *".to_string(),
            timezone: "UTC".to_string(),
            misfire_policy: "skip".to_string(),
            overlap_policy: overlap_policy.to_string(),
            lateness_grace_secs: 60,
            enabled: true,
            project_root: None,
            signer_fingerprint: "11".repeat(32),
            spec_hash: "22".repeat(32),
            registered_at: 0,
            execution: projectless_execution(),
        }
    }

    #[tokio::test]
    async fn selected_snapshot_stays_rooted_until_fire_binding_is_durable() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let state_root = ctx.app_root.path().join(ryeos_engine::AI_DIR).join("state");
        let state_db = ryeos_state::test_support::TestState::open(
            &state_root,
            Arc::new(ryeos_state::TrustStore::new()),
        )
        .unwrap();
        let state_authority = state_db.pinned_authority().unwrap();
        let selected_hash = "55".repeat(32);
        let project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "project:test".to_owned(),
            Some(std::path::PathBuf::from("/project")),
            selected_hash.clone(),
            ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let publication = {
            let guard = state_authority.acquire_shared_guard().unwrap();
            let mut roots = state_authority
                .require_recovery()
                .unwrap()
                .begin_staged_cas_roots_admitted(&guard, "scheduled-project-binding-test")
                .unwrap();
            roots
                .protect_object_hash_admitted(&guard, &selected_hash)
                .unwrap();
            ryeos_state::PendingCasPublication::new(state_authority.try_clone().unwrap(), roots)
        };
        *ctx.selected_binding.lock().unwrap() = Some(crate::ScheduledProjectBinding {
            authority: project_authority.clone(),
            pending_publication: Some(publication),
        });
        ctx.hang_dispatch
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut spec = make_spec("snapshot-handoff", "skip");
        spec.project_root = Some("/project".to_owned());
        spec.execution.policy.project =
            ryeos_engine::execution_contract::ProjectExecutionPolicy::Pinned {
                source: ryeos_engine::execution_contract::PinnedSource::CurrentHead {
                    project: ryeos_state::project_identity::PushedProject::test_named("demo"),
                },
                realization: ryeos_engine::execution_contract::PinnedRealization::ReadOnly,
                child_policy: ryeos_engine::execution_contract::ChildProjectPolicy::Inherit,
            };
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);
        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.binding_selected.notified(),
        )
        .await
        .expect("selection must reach the pre-persistence boundary");

        // Model a HEAD move removing every other root for the selected hash:
        // the fire is still unbound, so only its staged publication can retain
        // this exact generation during a concurrent GC root-gathering pass.
        assert!(ctx.db.operational_snapshot_roots().unwrap().is_empty());
        {
            let _gc_guard = state_authority.acquire_exclusive_guard(false).unwrap();
            let active = state_authority
                .require_recovery()
                .unwrap()
                .active_staged_cas_root_hashes()
                .unwrap();
            assert_eq!(active.object_hashes, vec![selected_hash.clone()]);
        }

        // Park the actual binding publisher at its journal boundary, after
        // selection has returned to the scheduler. This catches dropping the
        // temporary publication before persist_fire_snapshot has completed.
        let journal = state_root
            .join("schedules")
            .join(&spec.schedule_id)
            .join("fires.jsonl");
        let journal_lock = lillux::ExclusiveFileLock::acquire_existing(&journal).unwrap();
        ctx.binding_release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if ctx.db.pending_fire_outbox().unwrap() != 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authority binding must reach its blocked journal publication");
        let active = state_authority
            .require_recovery()
            .unwrap()
            .active_staged_cas_root_hashes()
            .unwrap();
        assert_eq!(active.object_hashes, vec![selected_hash.clone()]);
        drop(journal_lock);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.dispatch_started.notified(),
        )
        .await
        .expect("dispatch must follow durable authority publication");
        let fire = ctx.db.get_fire(&fire_id).unwrap().unwrap();
        assert_eq!(fire.project_authority, Some(project_authority));
        assert_eq!(
            ctx.db.operational_snapshot_roots().unwrap(),
            vec![selected_hash]
        );
        let active = state_authority
            .require_recovery()
            .unwrap()
            .active_staged_cas_root_hashes()
            .unwrap();
        assert!(active.object_hashes.is_empty());
        finish_detached_work(&ctx).await;
    }

    #[tokio::test]
    async fn lifetime_exhausted_schedule_is_auto_paused() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let now = lillux::time::timestamp_millis();
        let mut spec = make_spec("bounded", "skip");
        spec.schedule_type = "interval".to_owned();
        spec.expression = "60".to_owned();
        spec.registered_at = now - 200_000;
        spec.execution.max_fires = Some(1);
        ctx.db.upsert_spec(&spec).unwrap();

        // Before the single admitted boundary is recorded, nothing is exhausted.
        assert!(
            lifetime_exhausted_specs(std::slice::from_ref(&spec), ctx.as_ref(), now)
                .unwrap()
                .is_empty()
        );

        let only_boundary = spec.registered_at + 60_000;
        ctx.db
            .upsert_fire(&FireRecord {
                fire_id: types::fire_id(&spec.schedule_id, only_boundary),
                schedule_id: spec.schedule_id.clone(),
                scheduled_at: only_boundary,
                reserved_at: only_boundary,
                dispatched_at: None,
                completed_at: Some(only_boundary),
                thread_id: None,
                status: "skipped".to_owned(),
                trigger_reason: "overlap_policy_skip".to_owned(),
                outcome: Some("overlap_policy_skip".to_owned()),
                signer_fingerprint: spec.signer_fingerprint.clone(),
                schedule_spec_hash: spec.spec_hash.clone(),
                project_authority: None,
                admitted_capsule_hash: None,
            })
            .unwrap();

        let exhausted =
            lifetime_exhausted_specs(std::slice::from_ref(&spec), ctx.as_ref(), now).unwrap();
        assert_eq!(
            exhausted,
            vec![(
                spec.schedule_id.clone(),
                spec.spec_hash.clone(),
                ScheduleAutoPauseReason::MaxFiresReached
            )]
        );
        assert!(pause_lifetime_exhausted(ctx.as_ref(), &exhausted).await);
        assert_eq!(*ctx.auto_pauses.lock().unwrap(), exhausted);
        assert!(!ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
        // A second pass sees nothing left to pause.
        assert!(!pause_lifetime_exhausted(ctx.as_ref(), &exhausted).await);
    }

    #[tokio::test]
    async fn authority_refusal_records_typed_outcome_and_pauses_schedule() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        *ctx.refuse_authority.lock().unwrap() =
            Some(ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::GrantRevoked);
        let spec = make_spec("revoked-owner", "skip");
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);

        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;

        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(fire.outcome.as_deref(), Some("authority_revoked"));
        assert_eq!(
            *ctx.auto_pauses.lock().unwrap(),
            vec![(
                spec.schedule_id.clone(),
                spec.spec_hash.clone(),
                ScheduleAutoPauseReason::AuthorityRevoked
            )]
        );
        assert!(!ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
    }

    /// A member's schedule refused by the membership launch gate (a class
    /// narrowed below a registered capability) records the refusal on its fire,
    /// launches nothing, pauses the schedule, and no later tick loads it.
    #[tokio::test]
    async fn narrowed_authority_refuses_the_fire_and_no_later_tick_fires_it() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        *ctx.refuse_authority.lock().unwrap() = Some(
            ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::CapabilityNoLongerCovered,
        );
        let spec = make_spec("narrowed-member", "skip");
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);

        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;

        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(fire.outcome.as_deref(), Some("authority_narrowed"));
        assert!(ctx.dispatched.lock().unwrap().is_empty());
        assert_eq!(
            *ctx.auto_pauses.lock().unwrap(),
            vec![(
                spec.schedule_id.clone(),
                spec.spec_hash.clone(),
                ScheduleAutoPauseReason::AuthorityNarrowed
            )]
        );
        assert!(!ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
        assert!(
            ctx.db
                .load_enabled_specs()
                .unwrap()
                .iter()
                .all(|enabled| enabled.schedule_id != spec.schedule_id),
            "a paused schedule is not loaded by the next tick"
        );
    }

    #[tokio::test]
    async fn launch_refusal_records_its_code_and_leaves_the_schedule_running() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        *ctx.refuse_launch.lock().unwrap() = Some("external_content_binding_unavailable");
        let spec = make_spec("unbound-content", "skip");
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);

        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;

        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(
            fire.outcome.as_deref(),
            Some("external_content_binding_unavailable")
        );
        assert!(ctx.auto_pauses.lock().unwrap().is_empty());
        assert!(ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
        // The stored fire holds the fixed code only: no detail, message or
        // binding of the refusal reaches the record or the fire journal.
        let stored = format!("{fire:?}");
        assert!(
            !stored.contains("no active operator binding") && !stored.contains("manifest abc"),
            "the fire record must not hold the refusal's detail: {stored}"
        );
        let journal = std::fs::read_to_string(
            ctx.app_root()
                .join(".ryeos/state/schedules")
                .join(&spec.schedule_id)
                .join("fires.jsonl"),
        )
        .unwrap_or_default();
        assert!(
            !journal.contains("no active operator binding") && !journal.contains("manifest abc"),
            "the fire journal must not hold the refusal's detail: {journal}"
        );
    }

    #[tokio::test]
    async fn expired_grant_records_authority_expired_and_pauses() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        *ctx.refuse_authority.lock().unwrap() =
            Some(ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::GrantExpired);
        let spec = make_spec("expired-owner", "skip");
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);

        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;

        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(fire.outcome.as_deref(), Some("authority_expired"));
        assert_eq!(
            *ctx.auto_pauses.lock().unwrap(),
            vec![(
                spec.schedule_id.clone(),
                spec.spec_hash.clone(),
                ScheduleAutoPauseReason::AuthorityExpired
            )]
        );
        assert!(!ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
    }

    #[tokio::test]
    async fn untyped_dispatch_failure_stays_dispatch_failed_and_does_not_pause() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let mut spec = make_spec("pinned-without-roots", "skip");
        spec.project_root = Some("/project".to_owned());
        spec.execution.policy.project =
            ryeos_engine::execution_contract::ProjectExecutionPolicy::Pinned {
                source: ryeos_engine::execution_contract::PinnedSource::CurrentHead {
                    project: ryeos_state::project_identity::PushedProject::test_named("demo"),
                },
                realization: ryeos_engine::execution_contract::PinnedRealization::ReadOnly,
                child_policy: ryeos_engine::execution_contract::ChildProjectPolicy::Inherit,
            };
        // The mock binds a pinned authority with no staged publication,
        // which the timer refuses: an ordinary, untyped failure.
        *ctx.selected_binding.lock().unwrap() = Some(crate::ScheduledProjectBinding {
            authority: ryeos_state::objects::ExecutionProjectAuthority::pinned(
                "project:test".to_owned(),
                Some(std::path::PathBuf::from("/project")),
                "55".repeat(32),
                ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                ryeos_state::objects::EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap(),
            pending_publication: None,
        });
        ctx.db.upsert_spec(&spec).unwrap();
        let fire_id = types::fire_id(&spec.schedule_id, 1000);

        dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.binding_selected.notified(),
        )
        .await
        .expect("binding reached");
        ctx.binding_release.notify_one();
        finish_detached_work(&ctx).await;

        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(fire.outcome.as_deref(), Some("dispatch_failed"));
        assert!(ctx.auto_pauses.lock().unwrap().is_empty());
        assert!(ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
    }

    #[tokio::test]
    async fn invalid_fire_projection_terminates_timer() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        ctx.db.begin_fire_projection_rebuild().unwrap();
        let (_reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);

        let error = run(ctx, reload_rx, std::future::pending::<()>())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("fire projection became incomplete")
        );
    }

    /// A long-running scheduled job must not hold the timer or the runtime
    /// gate: `dispatch_fire` returns once the fire is durably reserved, the
    /// detached admission advances it to `dispatched`, and a gate WRITER
    /// (scheduler/register, project apply-snapshot) can proceed while the job
    /// is still running.
    #[tokio::test]
    async fn dispatch_fire_is_detached_and_releases_gate() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        ctx.hang_dispatch
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let spec = make_spec("long-job", "skip");
        let scheduled_at = 1000;
        let fire_id = types::fire_id(&spec.schedule_id, scheduled_at);

        // Mirror the timer loop: dispatch while holding the gate's read guard.
        let gate = ctx.scheduler_runtime_gate();
        {
            let _read = gate.clone().try_read_owned().expect("gate free");
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                dispatch_fire(&ctx, &fire_id, &spec, scheduled_at, "normal", false),
            )
            .await
            .expect("dispatch_fire must return while the job is still running")
            .expect("fire admission must succeed");
        }

        // The job actually started (and is parked).
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.dispatch_started.notified(),
        )
        .await
        .expect("spawned dispatch must start");

        // Detached admission publishes the dispatched authority after the
        // launch handoff. Reservation is intentionally visible before then.
        let fire = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire claimed");
                if fire.status == "dispatched" {
                    break fire;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached admission must publish dispatched authority");
        assert_eq!(fire.status, "dispatched");

        // A gate writer must not block behind the running job. We only
        // assert the writer *acquires* within the timeout; the guard itself
        // is unused and released immediately.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), gate.write())
            .await
            .expect("gate writer must acquire while a scheduled job is running");

        ctx.dispatch_release.notify_one();
        finish_detached_work(&ctx).await;
    }

    /// Shutdown joins every held dispatch place before the database closes, so
    /// a dispatch that fails while shutdown begins settles its fire first and
    /// the close then succeeds.
    #[tokio::test]
    async fn a_dispatch_in_flight_when_shutdown_begins_finishes_before_the_close() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        ctx.park_then_fail
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let spec = make_spec("shutdown-job", "skip");
        let scheduled_at = 1000;
        let fire_id = types::fire_id(&spec.schedule_id, scheduled_at);

        let outcome = dispatch_fire(&ctx, &fire_id, &spec, scheduled_at, "normal", false)
            .await
            .expect("fire admission must succeed");
        assert_eq!(outcome, FireDispatchOutcome::Enqueued);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ctx.dispatch_started.notified(),
        )
        .await
        .expect("the dispatch must start");

        let release = Arc::clone(&ctx.dispatch_release);
        let waiter = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move { ctx.close_and_join_places().await }
        });
        // The join waits on the parked dispatch.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), async {
                while !waiter.is_finished() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_err(),
            "the join must not finish while the dispatch is in flight"
        );
        release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the join ends once the dispatch settles")
            .unwrap();

        // The fire already carries the dispatch failure, and nothing is left
        // to hold the database: the close succeeds.
        let fire = ctx.db.get_fire(&fire_id).unwrap().expect("fire recorded");
        assert_eq!(fire.status, "failed");
        assert_eq!(fire.outcome.as_deref(), Some("dispatch_failed"));
        ctx.db.close().expect("the database closes after the join");
    }

    /// Once shutdown has closed the tracker a dispatch is refused before the
    /// fire is written.
    #[tokio::test]
    async fn a_dispatch_after_the_tracker_closed_writes_nothing() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        ctx.close_and_join_places().await;
        let spec = make_spec("late-job", "skip");
        let fire_id = types::fire_id(&spec.schedule_id, 1000);
        let outcome = dispatch_fire(&ctx, &fire_id, &spec, 1000, "normal", false)
            .await
            .expect("a refusal is an outcome");
        assert_eq!(outcome, FireDispatchOutcome::ShuttingDown);
        assert!(ctx.db.get_fire(&fire_id).unwrap().is_none());
    }

    /// Detached dispatch means a claimed fire's thread row may not exist
    /// yet at the next overlap evaluation. Skip/cancel_previous must
    /// treat that as still-pending, not proceed into a double-run.
    #[tokio::test]
    async fn overlap_holds_when_inflight_thread_not_yet_visible() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = MockContext::new(store.shared());
        for policy in ["skip", "cancel_previous"] {
            let spec = make_spec(&format!("race-{policy}"), policy);
            let fire_id = types::fire_id(&spec.schedule_id, 1000);
            let thread_id = types::thread_id_from_fire(&fire_id);
            let fire = FireRecord {
                fire_id,
                schedule_id: spec.schedule_id.clone(),
                scheduled_at: 1000,
                reserved_at: lillux::time::timestamp_millis(),
                dispatched_at: Some(lillux::time::timestamp_millis()),
                completed_at: None,
                thread_id: Some(thread_id),
                status: "dispatched".to_string(),
                trigger_reason: "normal".to_string(),
                outcome: None,
                signer_fingerprint: "11".repeat(32),
                schedule_spec_hash: spec.spec_hash.clone(),
                project_authority: Some(
                    ryeos_state::objects::ExecutionProjectAuthority::projectless(
                        ryeos_state::objects::EnvironmentAuthority::None,
                    )
                    .unwrap(),
                ),
                admitted_capsule_hash: Some("44".repeat(32)),
            };
            ctx.db.upsert_fire(&fire).unwrap();
            // No status entry for the deterministic thread → get_thread_status None.
            assert!(
                !overlap::check_overlap(&spec, &ctx).await.unwrap(),
                "policy {policy}: in-flight fire with invisible thread must hold the boundary"
            );
        }
    }

    #[tokio::test]
    async fn repair_stale_completed_fire_uses_result_failed_outcome() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = MockContext::new(store.shared());
        let thread_id = types::thread_id_from_fire("sched@1000");
        let fire = FireRecord {
            fire_id: "sched@1000".to_string(),
            schedule_id: "sched".to_string(),
            scheduled_at: 1000,
            reserved_at: lillux::time::timestamp_millis() - 60_001,
            dispatched_at: Some(lillux::time::timestamp_millis() - 60_000),
            completed_at: None,
            thread_id: Some(thread_id.clone()),
            status: "dispatched".to_string(),
            trigger_reason: "normal".to_string(),
            outcome: None,
            signer_fingerprint: "11".repeat(32),
            schedule_spec_hash: "22".repeat(32),
            project_authority: Some(
                ryeos_state::objects::ExecutionProjectAuthority::projectless(
                    ryeos_state::objects::EnvironmentAuthority::None,
                )
                .unwrap(),
            ),
            admitted_capsule_hash: Some("44".repeat(32)),
        };
        ctx.db.upsert_fire(&fire).unwrap();
        ctx.statuses
            .lock()
            .unwrap()
            .insert(thread_id.clone(), "completed".to_string());
        ctx.outcomes.lock().unwrap().insert(
            thread_id,
            ThreadResultOutcome::ResultFailed {
                reason: Some("boom".to_string()),
            },
        );

        repair_stale_fires(&ctx).await.unwrap();

        let updated = ctx.db.get_fire("sched@1000").unwrap().unwrap();
        assert_eq!(updated.status, "completed");
        assert_eq!(updated.outcome.as_deref(), Some("result_failed"));

        let jsonl = std::fs::read_to_string(
            ctx.app_root
                .path()
                .join(ryeos_engine::AI_DIR)
                .join("state")
                .join("schedules")
                .join("sched")
                .join("fires.jsonl"),
        )
        .unwrap();
        assert!(jsonl.contains(r#""outcome":"result_failed""#));
    }
    #[tokio::test]
    async fn run_now_fires_once_by_hand_and_leaves_the_schedules_plan_alone() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let spec = make_spec("by-hand", "allow");
        ctx.db.upsert_spec(&spec).unwrap();
        let timed = types::fire_id(&spec.schedule_id, 1000);
        dispatch_fire(&ctx, &timed, &spec, 1000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;
        let plan_at = |ctx: &Arc<MockContext>| {
            let last = ctx.db.get_last_fire(&spec.schedule_id).unwrap();
            let plan = planning::plan_schedule(&spec, last.as_ref(), 5_000);
            (last.map(|fire| fire.fire_id), plan.next_fire_at)
        };
        let before = plan_at(&ctx);

        let outcome = run_now(&ctx, &spec).await.unwrap();
        finish_detached_work(&ctx).await;

        let types::RunNowOutcome::Dispatched { fire_id, thread_id } = outcome else {
            panic!("expected a dispatched manual fire, got {outcome:?}");
        };
        let fire = ctx
            .db
            .get_fire(&fire_id)
            .unwrap()
            .expect("manual fire recorded");
        assert_eq!(fire.trigger_reason, "manual");
        assert_eq!(fire.thread_id.as_deref(), Some(thread_id.as_str()));
        assert!(ctx.dispatched.lock().unwrap().contains(&thread_id));
        // The planner still reads the timed fire as the last boundary.
        assert_eq!(plan_at(&ctx), before);
        assert_eq!(ctx.db.count_fires(&spec.schedule_id, None).unwrap(), 2);
        assert_eq!(ctx.db.count_manual_fires(&spec.schedule_id).unwrap(), 1);
        let after = ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap();
        assert_eq!(after.spec_hash, spec.spec_hash);
        assert!(after.enabled);
    }

    /// A press at the very instant a timed boundary is claimed still fires: the
    /// manual id never equals the boundary's. Two presses in one millisecond
    /// collide with each other only, typed.
    #[tokio::test]
    async fn run_now_never_collides_with_a_timed_boundary_and_only_with_itself() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let spec = make_spec("same-instant", "allow");
        ctx.db.upsert_spec(&spec).unwrap();
        let timed = types::fire_id(&spec.schedule_id, 5_000);
        dispatch_fire(&ctx, &timed, &spec, 5_000, "normal", false)
            .await
            .unwrap();
        finish_detached_work(&ctx).await;

        let outcome = run_now_at(&ctx, &spec, 5_000).await.unwrap();
        finish_detached_work(&ctx).await;
        let types::RunNowOutcome::Dispatched { fire_id, .. } = outcome else {
            panic!("a manual press beside a timed boundary must dispatch, got {outcome:?}");
        };
        assert_ne!(fire_id, timed);
        assert_eq!(fire_id, types::manual_fire_id(&spec.schedule_id, 5_000));

        assert_eq!(
            run_now_at(&ctx, &spec, 5_000).await.unwrap(),
            types::RunNowOutcome::Collision
        );
        assert_eq!(ctx.db.count_fires(&spec.schedule_id, None).unwrap(), 2);
    }

    #[tokio::test]
    async fn run_now_on_a_paused_schedule_claims_nothing() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let mut spec = make_spec("paused-by-hand", "allow");
        spec.enabled = false;
        ctx.db.upsert_spec(&spec).unwrap();

        assert_eq!(
            run_now(&ctx, &spec).await.unwrap(),
            types::RunNowOutcome::Paused
        );
        assert_eq!(ctx.db.count_fires(&spec.schedule_id, None).unwrap(), 0);
    }

    #[tokio::test]
    async fn run_now_obeys_a_skip_overlap_policy_while_a_fire_runs() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        let spec = make_spec("busy-by-hand", "skip");
        ctx.db.upsert_spec(&spec).unwrap();
        let running = types::fire_id(&spec.schedule_id, 1000);
        ctx.db
            .upsert_fire(&FireRecord {
                fire_id: running.clone(),
                schedule_id: spec.schedule_id.clone(),
                scheduled_at: 1000,
                reserved_at: 1000,
                dispatched_at: Some(1000),
                completed_at: None,
                thread_id: Some(types::thread_id_from_fire(&running)),
                status: "dispatched".to_owned(),
                trigger_reason: "normal".to_owned(),
                outcome: None,
                signer_fingerprint: spec.signer_fingerprint.clone(),
                schedule_spec_hash: spec.spec_hash.clone(),
                project_authority: Some(
                    ryeos_state::objects::ExecutionProjectAuthority::projectless(
                        ryeos_state::objects::EnvironmentAuthority::None,
                    )
                    .unwrap(),
                ),
                admitted_capsule_hash: Some("33".repeat(32)),
            })
            .unwrap();
        ctx.statuses
            .lock()
            .unwrap()
            .insert(types::thread_id_from_fire(&running), "running".to_owned());

        assert_eq!(
            run_now(&ctx, &spec).await.unwrap(),
            types::RunNowOutcome::OverlapSkip
        );
        assert_eq!(ctx.db.count_fires(&spec.schedule_id, None).unwrap(), 1);
    }

    #[tokio::test]
    async fn run_now_refuses_an_authority_that_cannot_hold_before_any_claim() {
        let store = crate::test_native::TestSchedulerDb::open();
        let ctx = Arc::new(MockContext::new(store.shared()));
        *ctx.refuse_authority.lock().unwrap() =
            Some(ryeos_scheduler_contract::ScheduledAuthorityRefusalKind::GrantExpired);
        let spec = make_spec("expired-by-hand", "allow");
        ctx.db.upsert_spec(&spec).unwrap();

        let outcome = run_now(&ctx, &spec).await.unwrap();
        finish_detached_work(&ctx).await;

        assert_eq!(
            outcome,
            types::RunNowOutcome::AuthorityRefused {
                outcome: "authority_expired".to_owned()
            }
        );
        // No fire row, no auto-pause, nothing dispatched; the schedule is as it was.
        assert_eq!(ctx.db.count_fires(&spec.schedule_id, None).unwrap(), 0);
        assert!(ctx.auto_pauses.lock().unwrap().is_empty());
        assert!(ctx.dispatched.lock().unwrap().is_empty());
        assert!(ctx.db.get_spec(&spec.schedule_id).unwrap().unwrap().enabled);
    }
}
