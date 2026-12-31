use super::*;

impl StateStore {
    /// Atomically tombstone a stop against process attachment, record it, and
    /// return the identity (if any) that won the attach race before the stop.
    ///
    /// The record is one `thread_stop_requested` per call; the first stop of
    /// the thread also records `thread_stop_fenced`, the time from which the
    /// thread admits no new work. A terminal thread gets no facts: its run is
    /// already over. The first writer's origin is kept in `thread_runtime`; see
    /// [`runtime_db::StopOrigin`]. Authorization is the caller's: this records
    /// and stops whatever it is asked to.
    pub fn request_thread_stop(
        &self,
        thread_id: &str,
        request: &StopRequest,
    ) -> Result<RuntimeInfo> {
        self.request_thread_stop_recorded(thread_id, request)
            .map(|(runtime, _)| runtime)
    }

    /// [`Self::request_thread_stop`], also returning the facts it wrote so the
    /// caller can publish them.
    pub fn request_thread_stop_recorded(
        &self,
        thread_id: &str,
        request: &StopRequest,
    ) -> Result<(RuntimeInfo, Vec<PersistedEventRecord>)> {
        request.validate()?;
        let permit = self.acquire_write_permit()?;
        let active = self
            .active_in_process_handlers
            .lock()
            .map_err(|_| anyhow!("active in-process-handler registry poisoned"))?;
        let g = self.lock()?;
        let runtime = g
            .runtime_db
            .get_runtime_info(thread_id)?
            .ok_or_else(|| anyhow!("runtime row missing before stop request: {thread_id}"))?;
        if let Some(refusal) = in_process_stop_refusal_locked(&active, &runtime, thread_id) {
            bail!("{}", refusal.message(thread_id));
        }
        let stopped =
            g.runtime_db
                .request_thread_stop(thread_id, request.intent, request.origin.stored())?;
        let facts = self
            .record_stop_request_locked(
                &g,
                permit.cas_guard(),
                thread_id,
                request,
                stopped.stop_requested_at_ms,
            )
            .with_context(|| {
                format!("the stop of {thread_id} is durable, but its request was not recorded")
            })?;
        Ok((stopped, facts))
    }

    /// Record a stop that a runtime-level write just merged into the thread's
    /// row under this same lock (a child born under a stopped parent, a
    /// shutdown tombstone, a recovery fence): its request fact and, when the
    /// thread has none, its fence fact. The stop itself is already durable, so
    /// a missing write permit or a failed append is logged, never raised.
    pub(in crate::state_store) fn record_merged_stop_locked(
        &self,
        g: &Inner,
        permit: Option<&StateMutationPermit>,
        thread_id: &str,
        request: &StopRequest,
    ) -> Vec<PersistedEventRecord> {
        let result = (|| -> Result<Vec<PersistedEventRecord>> {
            request.validate()?;
            let permit =
                permit.ok_or_else(|| anyhow!("no write permit to record the merged stop"))?;
            let fenced_at = g
                .runtime_db
                .get_runtime_info(thread_id)?
                .and_then(|runtime| runtime.stop_requested_at_ms);
            self.record_stop_request_locked(g, permit.cas_guard(), thread_id, request, fenced_at)
        })();
        result.unwrap_or_else(|error| {
            tracing::warn!(
                thread_id,
                error = %format!("{error:#}"),
                "a stop is durable, but its request could not be recorded"
            );
            Vec::new()
        })
    }

    /// Whether the thread is running, its stop is requested, admission is
    /// open and its stop window (fence recorded, no termination) is open: the
    /// only state in which a stopped runtime's bounded records may reach the
    /// event store.
    pub fn stop_window_is_open(&self, thread_id: &str) -> Result<bool> {
        if !self
            .process_attachment_admission_open
            .load(Ordering::Acquire)
        {
            return Ok(false);
        }
        let g = self.lock()?;
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(false);
        };
        if thread.status != ThreadStatus::Running.as_str() {
            return Ok(false);
        }
        let stopped = g
            .runtime_db
            .get_runtime_info(thread_id)?
            .is_some_and(|runtime| runtime.stop_intent.is_some());
        Ok(stopped && inside_stop_window(&g, thread_id)?)
    }

    /// Append the request fact, and the fence fact when the thread has none
    /// yet, for a thread whose stop columns were just merged under this same
    /// lock. The fence time is the merged stop's first request time.
    pub(in crate::state_store) fn record_stop_request_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        thread_id: &str,
        request: &StopRequest,
        fenced_at_ms: Option<i64>,
    ) -> Result<Vec<PersistedEventRecord>> {
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(Vec::new());
        };
        if is_terminal_status(&thread.status) {
            return Ok(Vec::new());
        }
        let mut facts = vec![fact(
            ryeos_state::event_types::THREAD_STOP_REQUESTED,
            request.payload(),
        )];
        if !has_stop_fact(g, thread_id, ryeos_state::event_types::THREAD_STOP_FENCED)? {
            let fenced_at = fenced_at_ms
                .ok_or_else(|| anyhow!("stop of {thread_id} merged without a request time"))?;
            facts.push(fact(
                ryeos_state::event_types::THREAD_STOP_FENCED,
                json!({ "fenced_at": fenced_at }),
            ));
        }
        append_events_locked(g, Some(cas_guard), &thread.chain_root_id, thread_id, &facts)
    }

    /// Record that the stopped thread showed it saw its stop, once per source,
    /// inside its stop window. Returns the written fact, or nothing when the
    /// thread has no fence, is already terminated, or this source already
    /// acknowledged.
    pub fn acknowledge_thread_stop(
        &self,
        thread_id: &str,
        source: StopAckSource,
    ) -> Result<Vec<PersistedEventRecord>> {
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let Some(thread) = g.state_db.get_thread(thread_id)? else {
            return Ok(Vec::new());
        };
        self.acknowledge_thread_stop_locked(
            &g,
            permit.cas_guard(),
            &thread.chain_root_id,
            thread_id,
            source,
        )
    }

    pub(in crate::state_store) fn acknowledge_thread_stop_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        source: StopAckSource,
    ) -> Result<Vec<PersistedEventRecord>> {
        if !inside_stop_window(g, thread_id)? {
            return Ok(Vec::new());
        }
        let already = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_STOP_ACKNOWLEDGED,
        )?
        .iter()
        .any(|record| {
            record.payload.get("source").and_then(Value::as_str) == Some(source.as_str())
        });
        if already {
            return Ok(Vec::new());
        }
        append_events_locked(
            g,
            Some(cas_guard),
            chain_root_id,
            thread_id,
            &[fact(
                ryeos_state::event_types::THREAD_STOP_ACKNOWLEDGED,
                json!({
                    "source": source.as_str(),
                    "at": lillux::time::timestamp_millis(),
                }),
            )],
        )
    }

    /// Note that this daemon is about to kill a stopped thread's process, so a
    /// finalization racing the kill leaves the termination fact to the kill.
    pub fn mark_stop_kill_in_flight(&self, thread_id: &str) -> Result<()> {
        self.stop_kill_methods
            .lock()
            .map_err(|_| anyhow!("stop kill registry poisoned"))?
            .insert(thread_id.to_owned(), StopKillState::InFlight);
        Ok(())
    }

    /// Record how this daemon's kill of a stopped thread's process went. When
    /// the thread already reached its terminal (its runtime or launcher
    /// finalized it while the kill ran), the termination fact is written now;
    /// otherwise the method waits for the finalization. A delivered SIGKILL
    /// whose group was not yet observed empty waits in every case: its
    /// termination is written only when the thread is finalized after the
    /// group settles.
    pub fn record_stop_kill_method(
        &self,
        thread_id: &str,
        method: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let mut kills = self
            .stop_kill_methods
            .lock()
            .map_err(|_| anyhow!("stop kill registry poisoned"))?;
        let thread = g.state_db.get_thread(thread_id)?;
        let settled_terminal = thread
            .as_ref()
            .is_some_and(|thread| is_terminal_status(&thread.status))
            && method != crate::process::SIGKILL_DELIVERED_UNSETTLED;
        if !settled_terminal {
            kills.insert(
                thread_id.to_owned(),
                StopKillState::Method(method.to_owned()),
            );
            return Ok(Vec::new());
        }
        kills.remove(thread_id);
        drop(kills);
        let thread = thread.expect("terminal thread row was read above");
        self.write_stop_termination_locked(
            &g,
            permit.cas_guard(),
            &thread.chain_root_id,
            thread_id,
            &thread.status,
            method,
        )
    }

    /// At a stopped thread's finalization, under the finalization's lock: the
    /// termination and unresolved-effect facts to commit just before its
    /// terminal event, or none while a kill of its process is still under way
    /// (that kill writes them once it returns).
    pub(in crate::state_store) fn stop_termination_for_finalize_locked(
        &self,
        g: &Inner,
        thread_id: &str,
        status: &str,
    ) -> Result<Vec<NewEventRecord>> {
        let method = {
            let mut kills = self
                .stop_kill_methods
                .lock()
                .map_err(|_| anyhow!("stop kill registry poisoned"))?;
            match kills.get(thread_id) {
                Some(StopKillState::InFlight) => return Ok(Vec::new()),
                Some(StopKillState::Method(method)) => {
                    let method = method.clone();
                    kills.remove(thread_id);
                    method
                }
                None => STOP_KILL_UNOBSERVED.to_owned(),
            }
        };
        self.stop_termination_facts_locked(g, thread_id, status, &method)
    }
}
