//! Durable ownership for an executor launch boundary.
//!
//! A recovery dispatcher must not report work as queued until it has won the
//! SQLite launch claim that authorizes the spawn.  Keeping that claim in an
//! owned guard lets the caller move ownership into a detached task; every
//! normal, error, cancellation, and panic drop then releases only its own row.

use ryeos_app::state::AppState;

pub(crate) enum ThreadLaunchClaimOutcome {
    Claimed(Box<ThreadLaunchClaim>),
    AlreadyClaimed,
}

pub(crate) enum RuntimeRecoveryClaimRotation {
    Rotated {
        claim: ThreadLaunchClaim,
        next_attempt: u32,
    },
    Exhausted {
        attempts: u32,
    },
    LostOwner,
    AdmissionClosed,
}

/// Owned authorization to launch one existing thread row.
///
/// The guard deliberately owns an `AppState`: recovery can acquire it on the
/// startup task and move it, together with the work, into `tokio::spawn` without
/// leaving a lifetime tied to startup.  Release is claim-id-qualified in the
/// runtime DB, so an expired/reclaimed claim can never be deleted by an older
/// owner dropping late.
pub(crate) struct ThreadLaunchClaim {
    state: AppState,
    thread_id: String,
    claim_id: String,
    /// Exact canonical owner bytes already admitted by the durable claim.
    /// Recovery handoff can install its failure owner without a new fallible
    /// serialization gap after claim rotation.
    canonical_owner: String,
}

/// True when `error` is the expected refusal of a launch claim after shutdown
/// closed launch admission.
pub(crate) fn is_launch_admission_closed(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ryeos_app::state_store::LaunchAdmissionClosed>()
        .is_some()
}

impl ThreadLaunchClaim {
    pub(crate) fn acquire(
        state: &AppState,
        thread_id: &str,
    ) -> anyhow::Result<ThreadLaunchClaimOutcome> {
        let claim_id = ryeos_app::thread_lifecycle::new_thread_id();
        match state.state_store.claim_thread_launch_active(
            thread_id,
            &claim_id,
            ryeos_app::runtime_db::daemon_generation_id(),
        )? {
            Some(claim) => {
                let canonical_owner = claim.claimed_by;
                Ok(ThreadLaunchClaimOutcome::Claimed(Box::new(Self {
                    state: state.clone(),
                    thread_id: thread_id.to_string(),
                    claim_id,
                    canonical_owner,
                })))
            }
            None => Ok(ThreadLaunchClaimOutcome::AlreadyClaimed),
        }
    }

    /// Reserve a pre-minted thread ID for a fresh launch before publishing it.
    ///
    /// This closes the live-recovery race completely: the thread row cannot be
    /// observed before its launch owner. A collision for a newly allocated ID
    /// is an invariant failure rather than a benign recovery skip.
    pub(crate) fn acquire_fresh(state: &AppState, thread_id: &str) -> anyhow::Result<Self> {
        let claim_id = ryeos_app::thread_lifecycle::new_thread_id();
        match state.state_store.reserve_fresh_thread_launch_active(
            thread_id,
            &claim_id,
            ryeos_app::runtime_db::daemon_generation_id(),
        )? {
            Some(claim) => {
                let canonical_owner = claim.claimed_by;
                Ok(Self {
                    state: state.clone(),
                    thread_id: thread_id.to_string(),
                    claim_id,
                    canonical_owner,
                })
            }
            None => anyhow::bail!(
                "fresh thread ID {thread_id} was already reserved by another launch owner"
            ),
        }
    }

    /// Move an already-active same-thread launcher to a new monotonic owner
    /// epoch after its attached process has exited nonterminally. The durable
    /// claim and process-local owner registry rotate atomically; the older
    /// guard may later drop safely because release is claim-id-qualified.
    pub(crate) fn rotate_after_runtime_recovery(
        state: &AppState,
        thread_id: &str,
        expected_launch_owner: &str,
        max_attempts: u32,
    ) -> anyhow::Result<RuntimeRecoveryClaimRotation> {
        let claim_id = ryeos_app::thread_lifecycle::new_thread_id();
        let outcome = state
            .state_store
            .rotate_active_thread_launch_claim_after_runtime_recovery(
                thread_id,
                expected_launch_owner,
                &claim_id,
                ryeos_app::runtime_db::daemon_generation_id(),
                max_attempts,
            )?;
        Ok(match outcome {
            ryeos_app::runtime_db::RuntimeRecoveryClaimRotation::Rotated {
                claim,
                next_attempt,
            } => RuntimeRecoveryClaimRotation::Rotated {
                claim: Self {
                    state: state.clone(),
                    thread_id: thread_id.to_string(),
                    claim_id,
                    canonical_owner: claim.claimed_by,
                },
                next_attempt,
            },
            ryeos_app::runtime_db::RuntimeRecoveryClaimRotation::Exhausted { attempts } => {
                RuntimeRecoveryClaimRotation::Exhausted { attempts }
            }
            ryeos_app::runtime_db::RuntimeRecoveryClaimRotation::LostOwner => {
                RuntimeRecoveryClaimRotation::LostOwner
            }
            ryeos_app::runtime_db::RuntimeRecoveryClaimRotation::AdmissionClosed => {
                RuntimeRecoveryClaimRotation::AdmissionClosed
            }
        })
    }

    pub(crate) fn canonical_owner(&self) -> anyhow::Result<String> {
        // Preserve the Result-shaped API used by existing launch paths, but do
        // not reserialize here. The durable claim owner was canonicalized and
        // stored atomically by StateStore before this guard was constructed.
        Ok(self.canonical_owner.clone())
    }
}

impl Drop for ThreadLaunchClaim {
    fn drop(&mut self) {
        let release = self.canonical_owner().and_then(|owner| {
            self.state.state_store.release_active_thread_launch_claim(
                &self.thread_id,
                &self.claim_id,
                &owner,
            )
        });
        if let Err(error) = release {
            tracing::warn!(
                thread_id = %self.thread_id,
                claim_id = %self.claim_id,
                error = %format!("{error:#}"),
                "failed to release owned thread launch claim"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A launch refused by a closed state-task tracker drops its future unrun,
    /// and the future owned the launch claim: the claim row is released, so
    /// nothing is left claimed and the thread can be claimed again, which is
    /// what the next start's recovery does.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_launch_refused_after_close_releases_its_claim() {
        let (_tmp, _store, state) =
            crate::augmentations::compose_context_positions::tests::lifecycle_test_state();
        let thread_id = ryeos_app::thread_lifecycle::new_thread_id();

        let claim = ThreadLaunchClaim::acquire_fresh(&state, &thread_id).expect("first claim");
        assert!(
            ThreadLaunchClaim::acquire_fresh(&state, &thread_id).is_err(),
            "while the claim is held, the thread cannot be claimed again"
        );

        assert_eq!(
            state
                .state_tasks
                .close_and_join(Duration::from_secs(5))
                .await,
            0
        );
        let refused = state.state_tasks.spawn(async move {
            let _claim = claim;
        });
        assert!(refused.is_err(), "a closed tracker refuses the launch");

        let again = ThreadLaunchClaim::acquire_fresh(&state, &thread_id)
            .expect("the refused launch released its claim");
        drop(again);
    }
}
