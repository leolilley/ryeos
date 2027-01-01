use super::*;

impl StateStore {
    /// Write the termination facts of a thread that already reached its
    /// terminal, after this daemon's kill of its process returned.
    pub(super) fn write_stop_termination_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        status: &str,
        kill_method: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        let facts = self.stop_termination_facts_locked(g, thread_id, status, kill_method)?;
        if facts.is_empty() {
            return Ok(Vec::new());
        }
        append_events_locked(g, Some(cas_guard), chain_root_id, thread_id, &facts)
    }

    /// `thread_stop_terminated` and then one `thread_effect_unresolved` per
    /// effect left unknown, once per thread and only for a thread whose stop
    /// was recorded (it holds a fence fact and no termination yet).
    pub(super) fn stop_termination_facts_locked(
        &self,
        g: &Inner,
        thread_id: &str,
        status: &str,
        kill_method: &str,
    ) -> Result<Vec<NewEventRecord>> {
        if !inside_stop_window(g, thread_id)? {
            return Ok(Vec::new());
        }
        let mut terminated = json!({ "status": status, "kill_method": kill_method });
        if let Some(settlement) = g.runtime_db.latest_thread_process_settlement(thread_id)? {
            terminated["settlement_ref"] = Value::String(settlement.digest()?);
        }
        let mut facts = vec![fact(
            ryeos_state::event_types::THREAD_STOP_TERMINATED,
            terminated,
        )];
        facts.extend(gather_unresolved_effects(g, thread_id)?);
        Ok(facts)
    }

    /// Record that a record named by one of the thread's unresolved effects
    /// settled: one `thread_effect_resolved`, only when an unresolved fact for
    /// that record exists and no resolved one does.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::state_store) fn record_effect_resolved_locked(
        &self,
        g: &Inner,
        cas_guard: &ryeos_state::CasMutationGuard,
        chain_root_id: &str,
        thread_id: &str,
        subsystem: &str,
        record_id: &str,
        outcome: &str,
    ) -> Result<Vec<PersistedEventRecord>> {
        if !has_stop_fact(
            g,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        )? {
            return Ok(Vec::new());
        }
        let names = |record: &PersistedEventRecord| {
            record.payload.get("subsystem").and_then(Value::as_str) == Some(subsystem)
                && record.payload.get("record_id").and_then(Value::as_str) == Some(record_id)
        };
        let unresolved = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
        )?
        .iter()
        .any(&names);
        if !unresolved {
            return Ok(Vec::new());
        }
        let resolved = stop_fact_rows(
            g,
            chain_root_id,
            thread_id,
            ryeos_state::event_types::THREAD_EFFECT_RESOLVED,
        )?
        .iter()
        .any(names);
        if resolved {
            return Ok(Vec::new());
        }
        append_events_locked(
            g,
            Some(cas_guard),
            chain_root_id,
            thread_id,
            &[fact(
                ryeos_state::event_types::THREAD_EFFECT_RESOLVED,
                json!({ "subsystem": subsystem, "record_id": record_id, "outcome": outcome }),
            )],
        )
    }

    /// After a subsystem settled records of `thread_id`, record each of the
    /// thread's unresolved effects whose record now holds a settled state as
    /// resolved, with that state as its outcome. Tool calls resolve through
    /// their late results, not here. The settlement is already committed: a
    /// missing write permit or a failed append is logged and never undoes it.
    pub(in crate::state_store) fn resolve_settled_effects_locked(
        &self,
        g: &Inner,
        cas_guard: Option<&ryeos_state::CasMutationGuard>,
        thread_id: &str,
    ) -> Vec<PersistedEventRecord> {
        let result = (|| -> Result<Vec<PersistedEventRecord>> {
            if !has_stop_fact(
                g,
                thread_id,
                ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
            )? {
                return Ok(Vec::new());
            }
            let cas_guard =
                cas_guard.ok_or_else(|| anyhow!("no write permit to record a settled effect"))?;
            let Some(thread) = g.state_db.get_thread(thread_id)? else {
                return Ok(Vec::new());
            };
            let unresolved = stop_fact_rows(
                g,
                &thread.chain_root_id,
                thread_id,
                ryeos_state::event_types::THREAD_EFFECT_UNRESOLVED,
            )?;
            let mut persisted = Vec::new();
            for fact in unresolved {
                let (Some(subsystem), Some(record_id)) = (
                    fact.payload.get("subsystem").and_then(Value::as_str),
                    fact.payload.get("record_id").and_then(Value::as_str),
                ) else {
                    continue;
                };
                let Some(state) = g
                    .runtime_db
                    .unresolved_effect_record_state(thread_id, subsystem, record_id)?
                else {
                    continue;
                };
                if runtime_db::UNRESOLVED_EFFECT_STATES.contains(&state.as_str()) {
                    continue;
                }
                persisted.extend(self.record_effect_resolved_locked(
                    g,
                    cas_guard,
                    &thread.chain_root_id,
                    thread_id,
                    subsystem,
                    record_id,
                    &state,
                )?);
            }
            Ok(persisted)
        })();
        result.unwrap_or_else(|error| {
            tracing::warn!(
                thread_id,
                error = %format!("{error:#}"),
                "failed to record a settled effect of a stopped thread"
            );
            Vec::new()
        })
    }

    /// [`Self::resolve_settled_effects_locked`] under its own write permit and
    /// lock, for a settlement that committed through another lock scope.
    pub fn resolve_settled_effects(&self, thread_id: &str) -> Vec<PersistedEventRecord> {
        let permit = self.acquire_write_permit().ok();
        let Ok(g) = self.lock() else {
            return Vec::new();
        };
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            thread_id,
        )
    }

    /// [`Self::resolve_settled_effects`] for the parent of a child whose link
    /// just settled: the child launch was the parent's effect.
    pub(in crate::state_store) fn resolve_settled_child_launch_locked(
        &self,
        g: &Inner,
        cas_guard: Option<&ryeos_state::CasMutationGuard>,
        child_thread_id: &str,
    ) -> Vec<PersistedEventRecord> {
        match g.runtime_db.child_link_parent_and_relation(child_thread_id) {
            Ok(Some((parent, _))) => self.resolve_settled_effects_locked(g, cas_guard, &parent),
            Ok(None) => Vec::new(),
            Err(error) => {
                tracing::warn!(
                    child_thread_id,
                    error = %format!("{error:#}"),
                    "failed to find the parent of a settled child launch"
                );
                Vec::new()
            }
        }
    }

    /// A runtime sent tool results for a thread that already reached its
    /// terminal. The results stay refused; each one that closes a tool call
    /// left open at the thread's stop records that call as resolved.
    pub fn record_late_tool_results(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        events: &[(String, Value)],
    ) -> Result<Vec<PersistedEventRecord>> {
        let operations: BTreeSet<&str> = events
            .iter()
            .filter(|(event_type, _)| event_type == ryeos_state::event_types::TOOL_CALL_RESULT)
            .filter_map(|(_, payload)| tool_call_operation_id(payload))
            .collect();
        if operations.is_empty() {
            return Ok(Vec::new());
        }
        let permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        let mut persisted = Vec::new();
        for operation_id in operations {
            persisted.extend(self.record_effect_resolved_locked(
                &g,
                permit.cas_guard(),
                chain_root_id,
                thread_id,
                STOP_EFFECT_TOOL_CALL,
                operation_id,
                "result_after_termination",
            )?);
        }
        Ok(persisted)
    }
}
