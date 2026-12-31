//! The candidate walk and row check every thread listing shares.
//!
//! A thread listing reads bounded candidate pages from the projection, which
//! locate rows but carry no read authority, and keeps a row only when its
//! caller's judgement of the signed thread subject admits it and the listed
//! row matches that subject field for field. A fixed scan budget bounds the
//! walk; an exhausted budget is never proof that no further row exists.

use anyhow::Result;

use crate::state_store::AuthoritativeThreadSubject;

/// Most projection candidates one listing examines.
pub const MAX_THREAD_LIST_CANDIDATES_SCANNED: usize = 8_192;

/// What one candidate walk found.
#[derive(Debug)]
pub struct AuthorizedThreadWalk {
    /// The admitted rows, in walk order.
    pub items: Vec<crate::state_store::ThreadListItem>,
    /// How many candidates were examined.
    pub scanned: usize,
    /// The position of the last candidate examined: a later walk that starts
    /// here resumes without examining any candidate twice.
    pub last: Option<ryeos_state::queries::ThreadListCursor>,
    /// Whether the projection had no candidate left after `last`. Neither an
    /// exhausted scan budget nor a full page proves this.
    pub source_ended: bool,
}

/// Walk candidate pages in `sort` order from just after `start` until
/// `limit` rows are admitted by `authorize`, the projection ends, or the scan
/// budget is spent. A page that does not advance its ordered locator, or
/// exceeds its bound, is refused.
pub fn collect_authorized_thread_items(
    limit: usize,
    sort: ryeos_state::queries::ThreadSort,
    start: Option<ryeos_state::queries::ThreadListCursor>,
    mut page: impl FnMut(
        usize,
        Option<&ryeos_state::queries::ThreadListCursor>,
    ) -> Result<Vec<crate::state_store::ThreadListItem>>,
    mut authorize: impl FnMut(&crate::state_store::ThreadListItem) -> Result<bool>,
) -> Result<AuthorizedThreadWalk> {
    let mut cursor = start;
    let mut scanned = 0usize;
    let mut authorized = Vec::with_capacity(limit);
    let mut source_ended = false;
    'walk: while authorized.len() < limit && scanned < MAX_THREAD_LIST_CANDIDATES_SCANNED {
        let page_limit = ryeos_state::queries::MAX_THREAD_CANDIDATE_PAGE
            .min(MAX_THREAD_LIST_CANDIDATES_SCANNED - scanned);
        let candidates = page(page_limit, cursor.as_ref())?;
        let count = candidates.len();
        if count > page_limit {
            anyhow::bail!("thread candidate reader exceeded its bounded page");
        }
        if count == 0 {
            source_ended = true;
            break;
        }
        for (index, item) in candidates.into_iter().enumerate() {
            scanned += 1;
            let next_cursor = ryeos_state::queries::ThreadListCursor::from_position(
                &item.created_at,
                &item.thread_id,
                &item.status,
            );
            if cursor.as_ref().is_some_and(|previous| {
                !thread_candidate_cursor_advances(previous, &next_cursor, sort)
            }) {
                anyhow::bail!("thread candidate page did not advance its ordered locator");
            }
            cursor = Some(next_cursor);
            if authorize(&item)? {
                authorized.push(item);
                if authorized.len() == limit {
                    source_ended = count < page_limit && index + 1 == count;
                    break 'walk;
                }
            }
        }
        if count < page_limit {
            source_ended = true;
            break;
        }
    }
    Ok(AuthorizedThreadWalk {
        items: authorized,
        scanned,
        last: cursor,
        source_ended,
    })
}

fn thread_candidate_cursor_advances(
    previous: &ryeos_state::queries::ThreadListCursor,
    next: &ryeos_state::queries::ThreadListCursor,
    sort: ryeos_state::queries::ThreadSort,
) -> bool {
    let previous_key = (&previous.created_at, &previous.thread_id);
    let next_key = (&next.created_at, &next.thread_id);
    match sort {
        ryeos_state::queries::ThreadSort::Default => next_key > previous_key,
        ryeos_state::queries::ThreadSort::Newest => next_key < previous_key,
        ryeos_state::queries::ThreadSort::Watch => {
            (next.watch_terminal & !previous.watch_terminal)
                || (next.watch_terminal == previous.watch_terminal && next_key < previous_key)
        }
    }
}

/// Whether a listed projection row is exactly the signed subject it was
/// judged by, field for field.
pub fn listed_thread_matches_signed_subject(
    item: &crate::state_store::ThreadListItem,
    signed: &AuthoritativeThreadSubject,
) -> bool {
    item.thread_id == signed.thread_id
        && item.chain_root_id == signed.chain_root_id
        && item.kind == signed.kind
        && item.item_ref == signed.item_ref
        && item.launch_mode == signed.launch_mode
        && item.current_site_id == signed.current_site_id
        && item.origin_site_id == signed.origin_site_id
        && item.upstream_thread_id == signed.upstream_thread_id
        && item.project_root.as_deref().map(std::path::Path::new) == signed.project_root.as_deref()
        && item.created_at == signed.created_at
        && item.updated_at == signed.updated_at
        && item.status == signed.status.as_str()
        && item.requested_by == signed.requested_by
        && item.project_authority.as_ref() == Some(&signed.project_authority)
        && item.admitted_launch_capsule_hash == signed.admitted_launch_capsule_hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(index: usize) -> crate::state_store::ThreadListItem {
        crate::state_store::ThreadListItem {
            thread_id: format!("T-{index:05}"),
            chain_root_id: format!("T-{index:05}"),
            kind: "tool".into(),
            status: "running".into(),
            item_ref: "tool:example".into(),
            launch_mode: "wait".into(),
            current_site_id: "site:host".into(),
            origin_site_id: "site:host".into(),
            upstream_thread_id: None,
            successor_thread_id: None,
            requested_by: None,
            project_root: None,
            project_authority: None,
            lifecycle_authority: None,
            admitted_launch_capsule_hash: None,
            created_at: "same-time".into(),
            updated_at: "same-time".into(),
        }
    }

    #[test]
    fn signed_first_thread_list_refills_after_foreign_first_page() {
        let walk = collect_authorized_thread_items(
            2,
            ryeos_state::queries::ThreadSort::Default,
            None,
            |page_limit, after| {
                let start = after
                    .map(|cursor| cursor.thread_id[2..].parse::<usize>().unwrap() + 1)
                    .unwrap_or(0);
                Ok((start..(start + page_limit).min(300))
                    .map(candidate)
                    .collect())
            },
            |item| Ok(item.thread_id == "T-00258" || item.thread_id == "T-00259"),
        )
        .unwrap();
        assert_eq!(walk.scanned, 260);
        assert!(!walk.source_ended);
        assert_eq!(
            walk.items
                .iter()
                .map(|item| item.thread_id.as_str())
                .collect::<Vec<_>>(),
            ["T-00258", "T-00259"]
        );
    }

    #[test]
    fn signed_first_thread_list_has_a_fixed_foreign_candidate_scan_budget() {
        let walk = collect_authorized_thread_items(
            1,
            ryeos_state::queries::ThreadSort::Default,
            None,
            |page_limit, after| {
                let start = after
                    .map(|cursor| cursor.thread_id[2..].parse::<usize>().unwrap() + 1)
                    .unwrap_or(0);
                Ok((start..start + page_limit).map(candidate).collect())
            },
            |_| Ok(false),
        )
        .unwrap();
        assert!(walk.items.is_empty());
        assert_eq!(walk.scanned, MAX_THREAD_LIST_CANDIDATES_SCANNED);
        assert!(!walk.source_ended);
    }

    #[test]
    fn candidate_cursor_must_advance_in_the_selected_sort_order() {
        use ryeos_state::queries::{ThreadListCursor, ThreadSort};
        let first = ThreadListCursor::from_position("time-a", "T-a", "running");
        let later = ThreadListCursor::from_position("time-a", "T-b", "running");
        assert!(thread_candidate_cursor_advances(
            &first,
            &later,
            ThreadSort::Default
        ));
        assert!(!thread_candidate_cursor_advances(
            &first,
            &later,
            ThreadSort::Newest
        ));
        let terminal = ThreadListCursor::from_position("time-z", "T-z", "completed");
        assert!(thread_candidate_cursor_advances(
            &first,
            &terminal,
            ThreadSort::Watch
        ));
        assert!(!thread_candidate_cursor_advances(
            &terminal,
            &first,
            ThreadSort::Watch
        ));
    }

    #[test]
    fn listed_status_and_item_must_match_signed_subject() {
        use crate::state_store::ThreadListItem;
        use crate::thread_lifecycle::{ExecutionFacts, ThreadListView};
        use ryeos_state::objects::{ExecutionProjectAuthority, ThreadStatus};

        let authority = ExecutionProjectAuthority::PROJECTLESS;
        let signed = AuthoritativeThreadSubject {
            thread_id: "T-listed".into(),
            chain_root_id: "T-listed".into(),
            kind: "tool".into(),
            item_ref: "tool:example".into(),
            executor_ref: "native:tool".into(),
            launch_mode: "wait".into(),
            current_site_id: "site:host".into(),
            origin_site_id: "site:host".into(),
            upstream_thread_id: None,
            project_root: None,
            created_at: "created".into(),
            updated_at: "updated".into(),
            started_at: None,
            finished_at: None,
            status: ThreadStatus::Running,
            requested_by: Some("operator".into()),
            owner: None,
            project_authority: authority.clone(),
            admitted_launch_capsule_hash: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        let mut row = ThreadListView {
            item: ThreadListItem {
                thread_id: signed.thread_id.clone(),
                chain_root_id: signed.chain_root_id.clone(),
                kind: signed.kind.clone(),
                status: signed.status.as_str().into(),
                item_ref: signed.item_ref.clone(),
                launch_mode: signed.launch_mode.clone(),
                current_site_id: signed.current_site_id.clone(),
                origin_site_id: signed.origin_site_id.clone(),
                upstream_thread_id: None,
                successor_thread_id: None,
                requested_by: signed.requested_by.clone(),
                project_root: None,
                project_authority: Some(authority),
                lifecycle_authority: None,
                admitted_launch_capsule_hash: None,
                created_at: signed.created_at.clone(),
                updated_at: signed.updated_at.clone(),
            },
            acts: None,
            execution: ExecutionFacts {
                supports_continuation: false,
                supports_operator_followup: false,
            },
            follow: None,
            project: None,
            pending: 0,
            facets: Default::default(),
            title: None,
            current_node: None,
            error: None,
        };
        assert!(listed_thread_matches_signed_subject(&row.item, &signed));
        row.item.status = "completed".into();
        assert!(!listed_thread_matches_signed_subject(&row.item, &signed));
        row.item.status = signed.status.as_str().into();
        row.item.item_ref = "tool:other".into();
        assert!(!listed_thread_matches_signed_subject(&row.item, &signed));
    }
}
