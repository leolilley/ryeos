//! Dedicated session admission, commands, approvals and worker scopes.
use super::*;

/// Threads of one owner read before an attention read gives up: the bound on
/// how many of the caller's own threads one answer walks. Other identities'
/// threads never count toward it.
pub const OWNED_THREAD_SCAN_BOUND: usize = 2_048;

/// An owner's live threads outnumber [`OWNED_THREAD_SCAN_BOUND`]; the answer
/// would silently miss rows, so the read is refused.
#[derive(Debug, thiserror::Error)]
#[error(
    "the caller holds more than {bound} live threads; the read is refused rather than answered short"
)]
pub struct OwnedThreadScanBound {
    pub bound: usize,
}

/// A history cursor names a thread outside the scope the walk reads (or none
/// at all); it is refused exactly as a malformed cursor is.
#[derive(Debug, thiserror::Error)]
#[error("cursor is not a history cursor")]
pub struct InvalidApprovalHistoryCursor;

/// One page of the owner's threads (newest first) and the cursor of the next
/// page, `None` when the owner has no thread past this page.
pub struct OwnedThreadPage {
    pub threads: Vec<ThreadListItem>,
    pub next: Option<queries::ThreadListCursor>,
}

/// The session rows of one page of the owner's threads and the cursor of the
/// next page of threads (`None` when none remain). A page may hold no rows and
/// still carry a cursor.
pub struct OwnedSessionPage<T> {
    pub rows: Vec<T>,
    pub next: Option<queries::ThreadListCursor>,
}

/// Where an approval-history walk resumes: the keyset of the last thread read
/// in full, or, when a thread's approvals did not all fit, `resume` naming that
/// thread (its own keyset too) and the keyset of the last approval returned
/// from it; the walk then finishes that thread and goes on after it.
/// `after_thread` is not read when `resume` is set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalHistoryCursor {
    pub after_thread: Option<(String, String)>,
    pub resume: Option<ApprovalHistoryResume>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalHistoryResume {
    pub created_at: String,
    pub thread_id: String,
    pub time_ms: i64,
    pub approval_id: String,
}

/// Session rows one page of threads can hold: one per thread.
const SESSION_ROWS_PER_PAGE: usize = 256;

/// The cursor that resumes `thread_id` after the last row of `rows`.
fn history_resume(
    created_at: &str,
    thread_id: &str,
    rows: &[runtime_db::DedicatedSessionApprovalHistory],
) -> Result<ApprovalHistoryCursor> {
    let last = rows
        .last()
        .context("a thread with approvals past the limit returned none")?;
    Ok(ApprovalHistoryCursor {
        after_thread: None,
        resume: Some(ApprovalHistoryResume {
            created_at: created_at.to_owned(),
            thread_id: thread_id.to_owned(),
            time_ms: last
                .resolved_at_ms
                .or(last.delivery_settled_at_ms)
                .unwrap_or(last.created_at_ms),
            approval_id: last.approval_id.clone(),
        }),
    })
}

impl StateStore {
    pub fn admit_dedicated_session(&self, session: NewDedicatedSession<'_>) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.admit_dedicated_session(session)
    }

    pub fn admit_dedicated_session_with_remote(
        &self,
        session: NewDedicatedSession<'_>,
        remote_thread_id: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .admit_dedicated_session_with_remote(session, Some(remote_thread_id))
    }

    pub fn admit_dedicated_session_continuing(
        &self,
        session: NewDedicatedSession<'_>,
        remote_thread_id: &str,
        continued_from_placement: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.admit_dedicated_session_continuing(
            session,
            remote_thread_id,
            continued_from_placement,
        )
    }

    pub fn dedicated_session_continuing(
        &self,
        placement_thread_id: &str,
    ) -> Result<Option<String>> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_continuing(placement_thread_id)
    }

    pub fn dedicated_session_continued_from(
        &self,
        placement_thread_id: &str,
    ) -> Result<Option<String>> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_continued_from(placement_thread_id)
    }

    pub fn admit_dedicated_session_from_reservation(
        &self,
        session: NewDedicatedSession<'_>,
        remote_thread_id: Option<&str>,
        reservation_id: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.admit_dedicated_session_from_reservation(
            session,
            remote_thread_id,
            reservation_id,
        )
    }

    pub fn dedicated_session(
        &self,
        placement_thread_id: &str,
    ) -> Result<Option<DedicatedSessionRecord>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_session(placement_thread_id)
    }

    pub fn dedicated_sessions_in_state(
        &self,
        state: &str,
    ) -> Result<Vec<runtime_db::DedicatedSessionRecord>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_sessions_in_state(state)
    }

    pub fn terminalize_unattached_dedicated_session(
        &self,
        placement_thread_id: &str,
        reason: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .terminalize_unattached_dedicated_session(placement_thread_id, reason)?;
        drop(g);
        self.note_closed_worker_scope_retirement_for_session(placement_thread_id);
        Ok(())
    }

    pub fn fail_dedicated_session_start(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        worker_boot_epoch: u64,
        reason: &str,
        cleanup_proved: bool,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.fail_dedicated_session_start(
            placement_thread_id,
            worker_instance_id,
            worker_boot_epoch,
            reason,
            cleanup_proved,
        )?;
        drop(g);
        if cleanup_proved {
            self.note_closed_worker_scope_retirement_for_session(placement_thread_id);
        }
        Ok(())
    }

    pub fn bind_dedicated_remote_thread(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        worker_boot_epoch: u64,
        remote_thread_id: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.bind_dedicated_remote_thread(
            placement_thread_id,
            worker_instance_id,
            worker_boot_epoch,
            remote_thread_id,
        )
    }

    pub fn observe_dedicated_remote_reattach(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        remote_thread_id: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.observe_dedicated_remote_reattach(
            placement_thread_id,
            worker_boot_epoch,
            remote_thread_id,
        )
    }

    pub fn settle_dedicated_remote_recovery_status(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        remote_thread_id: &str,
        remote_status: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.settle_dedicated_remote_recovery_status(
            placement_thread_id,
            worker_boot_epoch,
            remote_thread_id,
            remote_status,
        )
    }

    pub fn prepare_dedicated_session_recovery(
        &self,
        placement_thread_id: &str,
        credential_generation: u64,
        credential_lock_owner: &str,
        admitted_workspace_id: &str,
    ) -> Result<u64> {
        let g = self.lock()?;
        self.authorize_dedicated_workspace_contact_locked(
            &g,
            placement_thread_id,
            admitted_workspace_id,
        )?;
        g.runtime_db.prepare_dedicated_session_recovery(
            placement_thread_id,
            credential_generation,
            credential_lock_owner,
            admitted_workspace_id,
        )
    }

    pub fn fail_dedicated_candidate_disposition(
        &self,
        placement_thread_id: &str,
        reserved_state: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .fail_dedicated_candidate_disposition(placement_thread_id, reserved_state)
    }

    pub fn cancel_dedicated_candidate_for_root_stop(
        &self,
        placement_thread_id: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .cancel_dedicated_candidate_for_root_stop(placement_thread_id)
    }

    pub fn observe_dedicated_session_state(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        expected: &str,
        next: &str,
        expected_turn_id: Option<&str>,
        next_turn_id: Option<&str>,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.observe_dedicated_session_state(
            placement_thread_id,
            worker_boot_epoch,
            expected,
            next,
            expected_turn_id,
            next_turn_id,
        )
    }

    pub fn reserve_dedicated_session_command(
        &self,
        command: NewDedicatedSessionCommand<'_>,
    ) -> Result<DedicatedSessionCommandRecord> {
        let g = self.lock()?;
        g.runtime_db.reserve_dedicated_session_command(command)
    }

    pub fn reserve_dedicated_session_bounded_outcome(
        &self,
        placement_thread_id: &str,
        outcome: &ryeos_runtime::callback::DedicatedSessionBoundedOutcome,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .reserve_dedicated_session_bounded_outcome(placement_thread_id, outcome)
    }

    pub fn require_bounded_route_contact_admission(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        command_kind: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.require_bounded_route_contact_admission(
            placement_thread_id,
            worker_boot_epoch,
            command_kind,
        )
    }

    pub fn settled_dedicated_session_command_replay(
        &self,
        placement_thread_id: &str,
        idempotency_key: &str,
        command_kind: &str,
        request_digest: &str,
        payload: &serde_json::Value,
    ) -> Result<Option<DedicatedSessionCommandRecord>> {
        let g = self.lock()?;
        g.runtime_db.settled_dedicated_session_command_replay(
            placement_thread_id,
            idempotency_key,
            command_kind,
            request_digest,
            payload,
        )
    }

    pub fn dedicated_session_command(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
    ) -> Result<Option<DedicatedSessionCommandRecord>> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_command(placement_thread_id, command_sequence)
    }

    pub fn dedicated_session_command_by_key(
        &self,
        placement_thread_id: &str,
        idempotency_key: &str,
    ) -> Result<Option<DedicatedSessionCommandRecord>> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_command_by_key(placement_thread_id, idempotency_key)
    }

    pub fn dedicated_session_commands(
        &self,
        placement_thread_id: &str,
    ) -> Result<Vec<DedicatedSessionCommandRecord>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_session_commands(placement_thread_id)
    }

    pub fn dedicated_session_checkpoint_settlement_digest(
        &self,
        placement_thread_id: &str,
    ) -> Result<String> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_checkpoint_settlement_digest(placement_thread_id)
    }

    pub fn dedicated_command_outbox_records(&self) -> Result<Vec<DedicatedSessionCommandRecord>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_command_outbox_records()
    }

    pub fn mark_dedicated_command_contacted(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.mark_dedicated_command_contacted(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
        )
    }

    pub fn settle_dedicated_command_uncontacted(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
        result: &Value,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.settle_dedicated_command_uncontacted(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
            result,
        )
    }

    pub fn repair_fenced_dedicated_command_budget_refusal(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
        result: &Value,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.repair_fenced_dedicated_command_budget_refusal(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
            result,
        )
    }

    pub fn settle_dedicated_command(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
        succeeded: bool,
        result: &Value,
    ) -> Result<()> {
        let permit = self.acquire_write_permit().ok();
        let g = self.lock()?;
        g.runtime_db.settle_dedicated_command(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
            succeeded,
            result,
        )?;
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            placement_thread_id,
        );
        Ok(())
    }

    pub fn settle_recovered_dedicated_command(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
        succeeded: bool,
        result: &Value,
    ) -> Result<()> {
        let permit = self.acquire_write_permit().ok();
        let g = self.lock()?;
        g.runtime_db.settle_recovered_dedicated_command(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
            succeeded,
            result,
        )?;
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            placement_thread_id,
        );
        Ok(())
    }

    pub fn settle_terminal_recovered_dedicated_command(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
        succeeded: bool,
        result: &Value,
    ) -> Result<()> {
        let permit = self.acquire_write_permit().ok();
        let g = self.lock()?;
        g.runtime_db.settle_terminal_recovered_dedicated_command(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
            succeeded,
            result,
        )?;
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            placement_thread_id,
        );
        Ok(())
    }

    pub fn mark_dedicated_command_outcome_unknown(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.mark_dedicated_command_outcome_unknown(
            placement_thread_id,
            command_sequence,
            worker_boot_epoch,
        )
    }

    pub fn mark_committed_dedicated_command_contact_unknown(
        &self,
        placement_thread_id: &str,
        command_sequence: u64,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db
            .mark_committed_dedicated_command_contact_unknown(
                placement_thread_id,
                command_sequence,
                worker_boot_epoch,
            )
    }

    pub fn reserve_dedicated_observation_batch(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        first_sequence: u64,
        through_sequence: u64,
        previous_digest: Option<&str>,
        batch_digest: &str,
        canonical_batch: &serde_json::Value,
    ) -> Result<ObservationBatchReservation> {
        let g = self.lock()?;
        g.runtime_db.reserve_dedicated_observation_batch(
            placement_thread_id,
            worker_boot_epoch,
            first_sequence,
            through_sequence,
            previous_digest,
            batch_digest,
            canonical_batch,
        )
    }

    pub fn exact_dedicated_observation_batch_exists(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        first_sequence: u64,
        through_sequence: u64,
        previous_digest: Option<&str>,
        batch_digest: &str,
        canonical_batch: &serde_json::Value,
    ) -> Result<bool> {
        let g = self.lock()?;
        g.runtime_db.exact_dedicated_observation_batch_exists(
            placement_thread_id,
            worker_boot_epoch,
            first_sequence,
            through_sequence,
            previous_digest,
            batch_digest,
            canonical_batch,
        )
    }

    pub fn settle_dedicated_observation_batch(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        first_sequence: u64,
        batch_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.settle_dedicated_observation_batch(
            placement_thread_id,
            worker_boot_epoch,
            first_sequence,
            batch_digest,
        )
    }

    pub fn dedicated_observation_outbox_records(
        &self,
    ) -> Result<Vec<runtime_db::DedicatedObservationBatchRecord>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_observation_outbox_records()
    }

    pub fn discard_unappended_dedicated_observation_batch(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        first_sequence: u64,
        batch_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.discard_unappended_dedicated_observation_batch(
            placement_thread_id,
            worker_boot_epoch,
            first_sequence,
            batch_digest,
        )
    }

    pub fn mark_dedicated_observation_batch_unknown(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        first_sequence: u64,
        batch_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.mark_dedicated_observation_batch_unknown(
            placement_thread_id,
            worker_boot_epoch,
            first_sequence,
            batch_digest,
        )
    }

    pub fn create_dedicated_session_approval(
        &self,
        approval: NewDedicatedSessionApproval<'_>,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.create_dedicated_session_approval(approval)
    }

    pub fn pending_dedicated_session_approvals(
        &self,
        placement_thread_id: &str,
    ) -> Result<Vec<runtime_db::DedicatedSessionApprovalRecord>> {
        let g = self.lock()?;
        g.runtime_db
            .pending_dedicated_session_approvals(placement_thread_id)
    }

    /// One page of the threads `scope` selects (its `owner` is required),
    /// newest first by the projection keyset (`created_at`, `thread_id`).
    pub fn owned_thread_page(
        &self,
        scope: &queries::ThreadListFilter,
        after: Option<&queries::ThreadListCursor>,
    ) -> Result<OwnedThreadPage> {
        anyhow::ensure!(
            scope.owner.is_some(),
            "an owned thread page is read for one owner"
        );
        let page = queries::MAX_THREAD_CANDIDATE_PAGE;
        let threads =
            self.list_threads_candidate_page(page, scope, queries::ThreadSort::Newest, after)?;
        let next = if threads.len() == page {
            threads.last().map(|last| {
                queries::ThreadListCursor::from_position(
                    &last.created_at,
                    &last.thread_id,
                    &last.status,
                )
            })
        } else {
            None
        };
        Ok(OwnedThreadPage { threads, next })
    }

    /// Pending approvals of the sessions on the owner's live (non-terminal)
    /// threads, oldest first, at most `limit`. The owner's live threads are read
    /// from the projection; more than [`OWNED_THREAD_SCAN_BOUND`] of them is
    /// refused with [`OwnedThreadScanBound`], never answered short.
    pub fn pending_dedicated_session_approval_attention(
        &self,
        scope: &queries::ThreadListFilter,
        limit: usize,
    ) -> Result<Vec<runtime_db::DedicatedSessionApprovalProjection>> {
        let mut live = scope.clone();
        live.active_only = true;
        let mut ids = BTreeSet::new();
        let mut after = None;
        loop {
            let page = self.owned_thread_page(&live, after.as_ref())?;
            ids.extend(page.threads.into_iter().map(|thread| thread.thread_id));
            match page.next {
                None => break,
                Some(next) => {
                    if ids.len() >= OWNED_THREAD_SCAN_BOUND {
                        return Err(OwnedThreadScanBound {
                            bound: OWNED_THREAD_SCAN_BOUND,
                        }
                        .into());
                    }
                    after = Some(next);
                }
            }
        }
        let g = self.lock()?;
        g.runtime_db
            .pending_dedicated_session_approval_attention(Some(&ids), limit)
    }

    /// Retained candidates of the sessions on one page of the owner's threads,
    /// and the cursor of the next page of threads. A caller that must see the
    /// whole queue follows the cursor.
    pub fn dedicated_session_candidate_attention(
        &self,
        scope: &queries::ThreadListFilter,
        after: Option<&queries::ThreadListCursor>,
    ) -> Result<OwnedSessionPage<runtime_db::DedicatedSessionCandidateAttention>> {
        let page = self.owned_thread_page(scope, after)?;
        let ids = page
            .threads
            .into_iter()
            .map(|thread| thread.thread_id)
            .collect::<BTreeSet<_>>();
        let rows = {
            let g = self.lock()?;
            g.runtime_db
                .dedicated_session_candidate_attention(Some(&ids), SESSION_ROWS_PER_PAGE)?
        };
        Ok(OwnedSessionPage {
            rows,
            next: page.next,
        })
    }

    /// Settled approvals of the owner's sessions: newest thread first, then the
    /// newest approval in it, at most `limit`, reading from `cursor`. The second
    /// value is the cursor of the next walk, `None` when nothing remains. One
    /// call reads one page of threads, so it may hold fewer than `limit` rows
    /// and still return a cursor.
    pub fn dedicated_session_approval_history(
        &self,
        scope: &queries::ThreadListFilter,
        limit: usize,
        cursor: &ApprovalHistoryCursor,
    ) -> Result<(
        Vec<runtime_db::DedicatedSessionApprovalHistory>,
        Option<ApprovalHistoryCursor>,
    )> {
        let limit = limit.clamp(1, 499);
        let mut rows = Vec::new();
        // The keyset the next page of threads starts after.
        let mut last_full = cursor.after_thread.clone();
        if let Some(resume) = &cursor.resume {
            // The cursor is client-supplied: the thread it resumes must be one
            // the page would read for this owner and scope, and its keyset is
            // read from the thread, never taken from the cursor.
            let resume_created_at = self.thread_in_history_scope(scope, &resume.thread_id)?;
            let mut got = self.settled_approvals_of(
                &resume.thread_id,
                limit + 1,
                Some((resume.time_ms, resume.approval_id.as_str())),
            )?;
            if got.len() > limit {
                got.truncate(limit);
                rows.extend(got);
                let next = history_resume(&resume_created_at, &resume.thread_id, &rows)?;
                return Ok((rows, Some(next)));
            }
            rows.extend(got);
            last_full = Some((resume_created_at, resume.thread_id.clone()));
        }
        let after = last_full
            .as_ref()
            .map(|(created_at, thread_id)| queries::ThreadListCursor {
                created_at: created_at.clone(),
                thread_id: thread_id.clone(),
                watch_terminal: false,
            });
        let page = self.owned_thread_page(scope, after.as_ref())?;
        for thread in &page.threads {
            if rows.len() == limit {
                return Ok((
                    rows,
                    Some(ApprovalHistoryCursor {
                        after_thread: last_full,
                        resume: None,
                    }),
                ));
            }
            let remaining = limit - rows.len();
            let mut got = self.settled_approvals_of(&thread.thread_id, remaining + 1, None)?;
            if got.len() > remaining {
                got.truncate(remaining);
                rows.extend(got);
                let next = history_resume(&thread.created_at, &thread.thread_id, &rows)?;
                return Ok((rows, Some(next)));
            }
            rows.extend(got);
            last_full = Some((thread.created_at.clone(), thread.thread_id.clone()));
        }
        let next = page.next.map(|_| ApprovalHistoryCursor {
            after_thread: last_full,
            resume: None,
        });
        Ok((rows, next))
    }

    /// The `created_at` of thread `thread_id` when it is one `scope` selects:
    /// owned by the scope's owner, not of an excluded kind, inside its project
    /// roots. Any other thread is [`InvalidApprovalHistoryCursor`].
    fn thread_in_history_scope(
        &self,
        scope: &queries::ThreadListFilter,
        thread_id: &str,
    ) -> Result<String> {
        let Some(thread) = self.get_thread(thread_id)? else {
            return Err(InvalidApprovalHistoryCursor.into());
        };
        let owned = scope.owner.is_some()
            && self
                .thread_owner(&thread.chain_root_id, thread_id)?
                .as_ref()
                == scope.owner.as_ref();
        let kind_allowed = !scope.exclude_kinds.contains(&thread.kind);
        let project_allowed = scope.project_roots.as_ref().is_none_or(|roots| {
            thread
                .project_root
                .as_deref()
                .is_some_and(|root| roots.iter().any(|allowed| allowed.to_str() == Some(root)))
        });
        if !(owned && kind_allowed && project_allowed) {
            return Err(InvalidApprovalHistoryCursor.into());
        }
        Ok(thread.created_at)
    }

    fn settled_approvals_of(
        &self,
        thread_id: &str,
        limit: usize,
        after: Option<(i64, &str)>,
    ) -> Result<Vec<runtime_db::DedicatedSessionApprovalHistory>> {
        let ids = BTreeSet::from([thread_id.to_owned()]);
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_approval_history(Some(&ids), limit, after)
    }

    pub fn dedicated_session_approval(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
    ) -> Result<Option<runtime_db::DedicatedSessionApprovalRecord>> {
        let g = self.lock()?;
        g.runtime_db
            .dedicated_session_approval(placement_thread_id, approval_id)
    }

    pub fn dedicated_approval_has_exact_state(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        request_digest: &str,
        reservation_token: &str,
        decision_digest: &str,
        approval_state: &str,
    ) -> Result<bool> {
        let g = self.lock()?;
        g.runtime_db.dedicated_approval_has_exact_state(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            request_digest,
            reservation_token,
            decision_digest,
            approval_state,
        )
    }

    pub fn dedicated_approval_outbox_session_ids(&self) -> Result<Vec<String>> {
        let g = self.lock()?;
        g.runtime_db.dedicated_approval_outbox_session_ids()
    }

    pub fn reconcile_dedicated_approval_delivery_unknown(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.reconcile_dedicated_approval_delivery_unknown(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
        )
    }

    pub fn reconcile_dedicated_approval_stale_epoch(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.reconcile_dedicated_approval_stale_epoch(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
        )
    }

    pub fn reserve_dedicated_session_completion(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        completion_fence: &ryeos_runtime::callback::HostedCommandCompletionFence,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.reserve_dedicated_session_completion(
            placement_thread_id,
            worker_boot_epoch,
            completion_fence,
        )
    }

    pub fn reserve_dedicated_session_bounded_completion(
        &self,
        placement_thread_id: &str,
        worker_boot_epoch: u64,
        completion_fence: &ryeos_runtime::callback::HostedCommandCompletionFence,
        outcome: &ryeos_runtime::callback::DedicatedSessionBoundedOutcome,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.reserve_dedicated_session_bounded_completion(
            placement_thread_id,
            worker_boot_epoch,
            completion_fence,
            outcome,
        )
    }

    pub fn require_dedicated_session_route_frontier(
        &self,
        placement_thread_id: &str,
        expected_route_command_sequence: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.require_dedicated_session_route_frontier(
            placement_thread_id,
            expected_route_command_sequence,
        )
    }

    pub fn reserve_dedicated_session_approval_decision(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        request_digest: &str,
        decision_principal: &str,
        decision: &Value,
        decision_digest: &str,
        reservation_token: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.reserve_dedicated_session_approval_decision(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            request_digest,
            decision_principal,
            decision,
            decision_digest,
            reservation_token,
        )
    }

    pub fn mark_dedicated_approval_delivery_contacting(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        reservation_token: &str,
        decision_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.mark_dedicated_approval_delivery_contacting(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            reservation_token,
            decision_digest,
        )
    }

    pub fn settle_dedicated_approval_delivery(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        reservation_token: &str,
        decision_digest: &str,
    ) -> Result<()> {
        let permit = self.acquire_write_permit().ok();
        let g = self.lock()?;
        g.runtime_db.settle_dedicated_approval_delivery(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            reservation_token,
            decision_digest,
        )?;
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            placement_thread_id,
        );
        Ok(())
    }

    pub fn settle_recovered_dedicated_approval_delivery(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        reservation_token: &str,
        decision_digest: &str,
    ) -> Result<()> {
        let permit = self.acquire_write_permit().ok();
        let g = self.lock()?;
        g.runtime_db.settle_recovered_dedicated_approval_delivery(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            reservation_token,
            decision_digest,
        )?;
        self.resolve_settled_effects_locked(
            &g,
            permit.as_ref().map(StateMutationPermit::cas_guard),
            placement_thread_id,
        );
        Ok(())
    }

    pub fn mark_dedicated_approval_delivery_unknown(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        reservation_token: &str,
        decision_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.mark_dedicated_approval_delivery_unknown(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            reservation_token,
            decision_digest,
        )
    }

    pub fn expire_dedicated_session_approval(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.expire_dedicated_session_approval(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
        )
    }

    pub fn observe_dedicated_session_approval_expiry(
        &self,
        placement_thread_id: &str,
        approval_id: &str,
        worker_boot_epoch: u64,
        request_digest: &str,
    ) -> Result<()> {
        let g = self.lock()?;
        g.runtime_db.observe_dedicated_session_approval_expiry(
            placement_thread_id,
            approval_id,
            worker_boot_epoch,
            request_digest,
        )
    }

    /// Existing session/workspace journals authorize removal before Lillux
    /// touches the kernel resource. No StateStore lock spans OS operations;
    /// restart replays the same exact intent after a removal/commit crash.
    pub fn retire_closed_worker_scopes_for_workspace(&self, workspace_id: &str) -> Result<()> {
        let _permit = self.acquire_write_permit()?;
        let reserved = self
            .lock()?
            .runtime_db
            .reserve_closed_worker_scope_retirement(workspace_id)?;
        let Some((placement, retirement)) = reserved else {
            return Ok(());
        };
        if retirement.state == runtime_db::ScopeRetirementState::Retired {
            return Ok(());
        }
        for scope in &retirement.scopes {
            scope
                .retire_after_settlement()
                .map_err(anyhow::Error::msg)
                .context("retire exactly settled worker scope; durable intent retained")?;
        }
        self.lock()?
            .runtime_db
            .complete_closed_worker_scope_retirement(&placement, &retirement)
    }

    /// Startup recovery only, not a recurring SQLite poll. Ordinary closure
    /// drives retirement directly; failed removals keep their exact intents.
    pub fn resume_closed_worker_scope_retirements(&self) -> Result<()> {
        let workspaces = self
            .lock()?
            .runtime_db
            .closed_worker_scope_retirement_workspaces()?;
        for workspace in workspaces {
            self.note_closed_worker_scope_retirement(&workspace);
        }
        Ok(())
    }

    pub(super) fn note_closed_worker_scope_retirement(&self, workspace_id: &str) {
        if let Err(error) = self.retire_closed_worker_scopes_for_workspace(workspace_id) {
            // A retained resource is not failed candidate capture, nor is a
            // failed removal proof of process death. Preserve the closed
            // workspace and the retryable resource obligation independently.
            tracing::warn!(workspace_id, error = %error, "closed worker scope retirement remains pending");
        }
    }

    pub(super) fn note_closed_worker_scope_retirement_for_session(&self, placement: &str) {
        // Failed-start settlement can follow workspace closure. Drive that
        // ordering from the settlement event too; do not wait for a restart
        // or introduce a timer. The reservation rechecks every owner below.
        let workspace = (|| -> Result<Option<String>> {
            let g = self.lock()?;
            let Some(session) = g.runtime_db.dedicated_session(placement)? else {
                return Ok(None);
            };
            Ok(g.runtime_db
                .workspace(&session.workspace_id)?
                .filter(|workspace| workspace.state == runtime_db::WorkspaceState::Closed)
                .map(|workspace| workspace.workspace_id))
        })();
        match workspace {
            Ok(Some(workspace)) => self.note_closed_worker_scope_retirement(&workspace),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(placement, error = %error, "closed worker scope retirement lookup remains pending")
            }
        }
    }

    /// Re-drive the existing exact retirement owner after an idempotent
    /// terminal disposition retry. The disposition service has already
    /// reverified its immutable owner fact; this method neither discovers a
    /// scope nor grants removal authority of its own.
    pub fn resume_closed_worker_scope_retirement_for_session(&self, placement: &str) -> Result<()> {
        let workspace = {
            let g = self.lock()?;
            let session = g
                .runtime_db
                .dedicated_session(placement)?
                .ok_or_else(|| anyhow!("dedicated session disappeared before scope retirement"))?;
            g.runtime_db
                .workspace(&session.workspace_id)?
                .filter(|workspace| workspace.state == runtime_db::WorkspaceState::Closed)
                .map(|workspace| workspace.workspace_id)
                .ok_or_else(|| anyhow!("dedicated session workspace is not closed"))?
        };
        self.retire_closed_worker_scopes_for_workspace(&workspace)
    }

    /// Scope reservation uses the same workspace/shutdown admission owner as
    /// attachment. No child may be spawned until this pre-contact write commits.
    pub fn reserve_dedicated_worker_scope(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
        scope: &lillux::ProcessScopeAllocation,
    ) -> Result<()> {
        let g = self.lock()?;
        if !self
            .process_attachment_admission_open
            .load(Ordering::Acquire)
        {
            bail!("worker scope admission is closed for daemon shutdown");
        }
        let session = g
            .runtime_db
            .dedicated_session(placement_thread_id)?
            .ok_or_else(|| anyhow!("worker scope has no admitted dedicated session"))?;
        self.authorize_dedicated_workspace_contact_locked(
            &g,
            placement_thread_id,
            &session.workspace_id,
        )?;
        g.runtime_db.reserve_dedicated_worker_scope(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
            scope,
        )
    }

    pub fn bind_dedicated_worker_scope(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
        recovery: &lillux::ProcessScopeRecovery,
    ) -> Result<()> {
        let g = self.lock()?;
        if !self
            .process_attachment_admission_open
            .load(Ordering::Acquire)
        {
            bail!("worker scope binding is closed for daemon shutdown");
        }
        let session = g
            .runtime_db
            .dedicated_session(placement_thread_id)?
            .ok_or_else(|| anyhow!("worker scope has no admitted dedicated session"))?;
        self.authorize_dedicated_workspace_contact_locked(
            &g,
            placement_thread_id,
            &session.workspace_id,
        )?;
        g.runtime_db.bind_dedicated_worker_scope(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
            recovery,
        )
    }

    /// Trusted-process-group counterpart of `reserve_dedicated_worker_scope`:
    /// same shutdown and workspace admission, same pre-contact fence. No child
    /// may be spawned until this write commits.
    pub fn reserve_dedicated_worker_trusted_holding(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
    ) -> Result<()> {
        let g = self.lock()?;
        if !self
            .process_attachment_admission_open
            .load(Ordering::Acquire)
        {
            bail!("worker holding admission is closed for daemon shutdown");
        }
        let session = g
            .runtime_db
            .dedicated_session(placement_thread_id)?
            .ok_or_else(|| anyhow!("worker holding has no admitted dedicated session"))?;
        self.authorize_dedicated_workspace_contact_locked(
            &g,
            placement_thread_id,
            &session.workspace_id,
        )?;
        g.runtime_db.reserve_dedicated_worker_trusted_holding(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
        )
    }

    pub fn retire_dedicated_worker_trusted_holding(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
    ) -> Result<()> {
        self.lock()?
            .runtime_db
            .retire_dedicated_worker_trusted_holding(
                placement_thread_id,
                worker_instance_id,
                boot_epoch,
            )
    }

    pub fn dedicated_worker_trusted_holding(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
    ) -> Result<Option<runtime_db::DedicatedWorkerTrustedHolding>> {
        self.lock()?.runtime_db.dedicated_worker_trusted_holding(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
        )
    }

    /// The one decision of what an unattached trusted launcher's recorded host
    /// lifetime proves. Boot reconciliation and the operator's terminate both
    /// call it; the daemon evaluates it holding the node state lock.
    pub fn unattached_trusted_holding_proof(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
    ) -> Result<runtime_db::UnattachedTrustedHoldingProof> {
        self.lock()?.runtime_db.unattached_trusted_holding_proof(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
        )
    }

    pub fn dedicated_worker_scope(
        &self,
        placement_thread_id: &str,
        worker_instance_id: &str,
        boot_epoch: u64,
    ) -> Result<Option<runtime_db::DedicatedWorkerScopeReservation>> {
        self.lock()?.runtime_db.dedicated_worker_scope(
            placement_thread_id,
            worker_instance_id,
            boot_epoch,
        )
    }
}
