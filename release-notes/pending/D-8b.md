## A branch starts from the project version its anchor ran on

`trace/branch` now bases the new thread on the project snapshot the anchor thread was launched from, not on the parent's current project head. The snapshot must be in the project head's history; the branch is refused with `branch_base_not_in_history` when it is not, and `restore_history_incomplete` or `restore_history_limit_exceeded` when the history walk cannot finish. Only a key that acts for the project's owner may branch inside a stated project (`branch_not_project_owner`). An anchor that is missing, belongs to another chain or another project, or is a project thread where the parent has none (or the reverse), is refused with the same `branch_anchor_unavailable` answer in every case. The branch edge's payload gains `restore_link` with the base snapshot, the anchor thread and `head_publication_cleared`, `null` when there is no project to walk; the answer carries `head_publication_cleared` too. The branch thread's grant is the brancher's own; nothing of the anchor's grant, approvals or budget carries over.

A pinned generation without a stated project, or two live trees in different folders, is refused with `branch_anchor_unavailable` rather than branched from the parent's current project.

A branch from an earlier version keeps its result and never publishes it as the project's next head, even when the parent was set to (`head_publication_cleared` says when that happened); a parent that discards its result still does; the earlier version's work would otherwise replace the snapshots made since. A parent that is a live checkout or has no project cannot branch from an earlier version and is refused with `branch_anchor_unavailable`.

Branch events written before this release have no `restore_link`; readers of the edge treat a missing field as no link.

Detector: a branch from an anchor thread that recorded no launch snapshot is refused with `branch_anchor_no_base`
Operator steps:
- Re-run any thread that you still want to branch from and that was launched before this release recorded its launch snapshot; it cannot be used as an anchor until then.
