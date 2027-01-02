//! Failed runs that warrant the operator's attention.
use super::*;

/// Rows scanned per query. The scan is newest first, so a node with more
/// retained runs than this reports only the newest ones.
const MAX_RUN_ATTENTION_SCAN: usize = 2_000;

/// How a chain root came to exist, as far as the store records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOrigin {
    /// The root is linked as a child of another thread (a graph step, a
    /// callback child), not launched on its own.
    pub child: bool,
    /// The root's admitted launch capsule carries a scheduled-fire context.
    pub scheduled: bool,
    /// A live follow waiter waits on this chain.
    pub followed: bool,
}

impl RunOrigin {
    /// A run the principal launched directly raises attention. A child or
    /// scheduled run raises it only while something follows it.
    pub fn raises_attention(&self) -> bool {
        self.followed || !(self.child || self.scheduled)
    }
}

/// The chain head of a failed run that raises attention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedRunAttention {
    pub chain_root_id: String,
    pub thread_id: String,
    pub status: String,
    pub item_ref: String,
    pub project_root: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl StateStore {
    /// Chain heads owned by identity `owner` whose status is one of
    /// `statuses`, newest first, limited to runs the owner launched or follows.
    /// A superseded head (one with a continuation successor) is skipped. Which statuses count
    /// as failed is the caller's: the store attaches no meaning to them.
    pub fn failed_run_attention(
        &self,
        owner: &ryeos_state::principal_id::PrincipalId,
        project_root: Option<&std::path::Path>,
        statuses: &[String],
        limit: usize,
    ) -> Result<Vec<FailedRunAttention>> {
        if statuses.is_empty() {
            return Ok(Vec::new());
        }
        let filter = queries::ThreadListFilter {
            owner: Some(owner.clone()),
            project_roots: project_root.map(|root| vec![root.to_path_buf()]),
            ..Default::default()
        };
        let heads =
            self.list_threads_query(MAX_RUN_ATTENTION_SCAN, &filter, queries::ThreadSort::Newest)?;
        let mut raised = Vec::new();
        for head in heads {
            if raised.len() >= limit {
                break;
            }
            if head.successor_thread_id.is_some() || !statuses.contains(&head.status) {
                continue;
            }
            let origin = self.run_origin(&head.chain_root_id)?;
            if !origin.raises_attention() {
                continue;
            }
            raised.push(FailedRunAttention {
                chain_root_id: head.chain_root_id,
                thread_id: head.thread_id,
                status: head.status,
                item_ref: head.item_ref,
                project_root: head.project_root,
                created_at: head.created_at,
                updated_at: head.updated_at,
            });
        }
        Ok(raised)
    }

    fn run_origin(&self, chain_root_id: &str) -> Result<RunOrigin> {
        let child = self.child_link_relation(chain_root_id)?.is_some();
        let followed = self
            .get_follow_waiter_by_child_chain(chain_root_id)?
            .is_some();
        let scheduled = self
            .admitted_launch_capsule(chain_root_id)?
            .is_some_and(|capsule| {
                capsule
                    .sealed_invocation
                    .get("scheduled_fire")
                    .is_some_and(|fire| !fire.is_null())
            });
        Ok(RunOrigin {
            child,
            scheduled,
            followed,
        })
    }
}

/// A run parked on a question for a person, as the attention queue lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingInputAttention {
    pub chain_root_id: String,
    /// The parked successor: the thread an answer resumes.
    pub thread_id: String,
    /// The thread that raised the request: the thread an answer names.
    pub stopped_thread_id: String,
    pub item_ref: String,
    pub project_root: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub ask_id: String,
    pub prompt: String,
    pub options: Value,
    pub request_digest: String,
    pub option_set_digest: String,
}

impl StateStore {
    /// Runs owned by `owner` that wait for an answer: the parked-run index
    /// holds a wait whose stop is `awaiting_input` and whose answer has not
    /// been recorded. Oldest stop first. A run launched as a child or by a
    /// schedule is listed too, because nobody else will answer it.
    pub fn pending_input_attention(
        &self,
        owner: &ryeos_state::principal_id::PrincipalId,
        project_root: Option<&std::path::Path>,
        limit: usize,
    ) -> Result<Vec<PendingInputAttention>> {
        use ryeos_state::event_types::{RUN_RESUMED, RUN_STOPPED, THREAD_INPUT_REQUESTED};
        let mut raised = Vec::new();
        for wait in self.run_authority_waits()? {
            if raised.len() >= limit {
                break;
            }
            if wait.refused_code != crate::run_stop::AWAITING_INPUT_CODE {
                continue;
            }
            if self
                .thread_owner(&wait.chain_root_id, &wait.stopped_thread_id)?
                .as_ref()
                != Some(owner)
            {
                continue;
            }
            let Some(head) = self.get_thread(&wait.thread_id)? else {
                continue;
            };
            if let Some(root) = project_root
                && head.project_root.as_deref() != root.to_str()
            {
                continue;
            }
            let answered = crate::run_stop::find_chain_event(
                self,
                &wait.chain_root_id,
                RUN_RESUMED,
                Some(wait.stopped_event_chain_seq),
                |event| {
                    event.payload["stopped_event_chain_seq"].as_i64()
                        == Some(wait.stopped_event_chain_seq)
                        && event.payload["stopped_thread_id"].as_str()
                            == Some(wait.stopped_thread_id.as_str())
                },
            )?;
            if answered.is_some() {
                continue;
            }
            let Some(stop) = crate::run_stop::find_chain_event(
                self,
                &wait.chain_root_id,
                RUN_STOPPED,
                Some(wait.stopped_event_chain_seq - 1),
                |event| event.chain_seq == wait.stopped_event_chain_seq,
            )?
            else {
                continue;
            };
            let Some(ask_id) = stop.payload["ask_id"].as_str().map(str::to_owned) else {
                continue;
            };
            let Some(request) = crate::run_stop::find_chain_event(
                self,
                &wait.chain_root_id,
                THREAD_INPUT_REQUESTED,
                stop.payload["request_event_chain_seq"]
                    .as_i64()
                    .map(|seq| seq - 1),
                |event| event.payload["ask_id"] == ask_id.as_str(),
            )?
            else {
                continue;
            };
            let text = |key: &str| request.payload[key].as_str().unwrap_or_default().to_owned();
            raised.push(PendingInputAttention {
                chain_root_id: wait.chain_root_id.clone(),
                thread_id: wait.thread_id.clone(),
                stopped_thread_id: wait.stopped_thread_id.clone(),
                item_ref: head.item_ref,
                project_root: head.project_root,
                created_at: request.ts.clone(),
                updated_at: head.updated_at,
                prompt: text("prompt"),
                options: request.payload["options"].clone(),
                request_digest: text("request_digest"),
                option_set_digest: text("option_set_digest"),
                ask_id,
            });
        }
        Ok(raised)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_followed_child_or_scheduled_run_overrides_its_origin() {
        let origin = |child, scheduled, followed| RunOrigin {
            child,
            scheduled,
            followed,
        };
        assert!(origin(false, false, false).raises_attention());
        assert!(!origin(true, false, false).raises_attention());
        assert!(!origin(false, true, false).raises_attention());
        assert!(!origin(true, true, false).raises_attention());
        assert!(origin(true, false, true).raises_attention());
        assert!(origin(false, true, true).raises_attention());
    }
}
