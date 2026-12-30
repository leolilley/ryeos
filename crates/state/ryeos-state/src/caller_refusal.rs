//! Refusals a caller can act on, born below the dispatch layer.
//!
//! A refusal that sits in an `anyhow` chain would reach the caller as an
//! internal error. A [`CallerRefusal`] in the chain is recovered by the
//! dispatch layer instead: the caller gets its stable code and its fixed text.
//! The text is `&'static str`, so no node path, key name or cause can be
//! formatted into it; whatever helps the operator goes to the node log at the
//! site that raises the refusal.
//!
//! Every code is declared here, once, with its class. The class decides the
//! HTTP status, in one place ([`RefusalClass::status`]).

use std::fmt;

/// How a refusal is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalClass {
    /// The request asks for something this node cannot do as asked; the
    /// caller changes the request.
    Caller,
    /// The request is well formed but the node's configuration does not
    /// serve it.
    Configuration,
    /// The request conflicts with the current state of the node.
    Conflict,
    /// A condition of the node, not of the request: the operator acts. The
    /// answer is still typed so the operator knows which condition.
    NodeFault,
}

impl RefusalClass {
    /// The HTTP status of the class.
    pub const fn status(self) -> u16 {
        match self {
            Self::Caller => 400,
            Self::Configuration => 422,
            Self::Conflict => 409,
            Self::NodeFault => 500,
        }
    }
}

/// A refusal with a stable code and a fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerRefusal {
    pub code: &'static str,
    pub class: RefusalClass,
    pub message: &'static str,
}

impl fmt::Display for CallerRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for CallerRefusal {}

impl CallerRefusal {
    /// This refusal as an `anyhow` error, for a site that returns `anyhow`.
    pub fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(self)
    }

    /// The refusal in an `anyhow` chain, if there is one.
    pub fn in_chain(error: &anyhow::Error) -> Option<&CallerRefusal> {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<CallerRefusal>())
    }
}

/// A detached child cannot be born because its project root is no longer
/// admitted to the key that launched it; the reservation stored this refusal.
pub const RESUME_PROJECT_NOT_ADMITTED: CallerRefusal = CallerRefusal {
    code: "resume_project_not_admitted",
    class: RefusalClass::Conflict,
    message: "the detached child was not born: its project root is no longer admitted to the key that launched it",
};

/// A detached child cannot be born because its parent can no longer admit a
/// child; the reservation stored this refusal.
pub const PARENT_CANNOT_ADMIT_CHILD: CallerRefusal = CallerRefusal {
    code: "parent_cannot_admit_child",
    class: RefusalClass::Conflict,
    message: "the detached child was not born: its parent could no longer admit a child",
};

/// The node's vault holds a name its policy blocks.
pub const VAULT_STORE_REFUSED: CallerRefusal = CallerRefusal {
    code: "vault_store_refused",
    class: RefusalClass::NodeFault,
    message: "the node's vault holds a name its policy blocks; the node's operator must remove it",
};

/// A push declares schedules and the node's composition has no scheduler
/// service.
pub const PROJECT_SCHEDULES_NEED_SCHEDULER: CallerRefusal = CallerRefusal {
    code: "project_schedules_need_scheduler",
    class: RefusalClass::Configuration,
    message: "this project declares schedules but the selected composition has no scheduler service",
};

/// A remote qualification testimony names a product this node never received
/// from that origin.
pub const QUALIFIED_PRODUCT_NOT_RECEIVED: CallerRefusal = CallerRefusal {
    code: "qualified_product_not_received",
    class: RefusalClass::Conflict,
    message: "the qualified product was not received from this origin by this operator",
};

/// A testimony's attestation hash is not the hash of the attestation it
/// embeds.
pub const QUALIFICATION_ATTESTATION_HASH_MISMATCH: CallerRefusal = CallerRefusal {
    code: "qualification_attestation_hash_mismatch",
    class: RefusalClass::Caller,
    message: "remote qualification attestation hash differs from the embedded attestation",
};

/// An attestation offered as product qualification testimony is not one.
pub const ATTESTATION_NOT_PRODUCT_QUALIFICATION: CallerRefusal = CallerRefusal {
    code: "attestation_not_product_qualification",
    class: RefusalClass::Caller,
    message: "attestation is not product qualification testimony",
};

/// An attestation offered as activated-content qualification testimony is not
/// one.
pub const ATTESTATION_NOT_CONTENT_QUALIFICATION: CallerRefusal = CallerRefusal {
    code: "attestation_not_content_qualification",
    class: RefusalClass::Caller,
    message: "attestation is not activated-content qualification testimony",
};

/// A large-object chunk arrives at an offset the staged file does not reach.
pub const LARGE_OBJECT_CHUNK_OUT_OF_ORDER: CallerRefusal = CallerRefusal {
    code: "large_object_chunk_out_of_order",
    class: RefusalClass::Conflict,
    message: "large-object chunk is out of order",
};

/// A publication root is named that the staging capability did not upload.
pub const PUBLICATION_ROOT_NOT_STAGED: CallerRefusal = CallerRefusal {
    code: "publication_root_not_staged",
    class: RefusalClass::Caller,
    message: "publication root was not uploaded under this staging capability",
};

/// A staging capability is used by a principal other than its owner.
pub const UPLOAD_CAPABILITY_OTHER_PRINCIPAL: CallerRefusal = CallerRefusal {
    code: "upload_capability_other_principal",
    class: RefusalClass::Caller,
    message: "durable CAS upload capability belongs to another principal",
};

/// A staged chunk does not hash to what the manifest declares.
pub const LARGE_OBJECT_CHUNK_HASH_MISMATCH: CallerRefusal = CallerRefusal {
    code: "large_object_chunk_hash_mismatch",
    class: RefusalClass::Caller,
    message: "a chunk of the large object failed its hash",
};

/// A product transfer is offered by an operator other than the configured one.
pub const PRODUCT_TRANSFER_OTHER_OPERATOR: CallerRefusal = CallerRefusal {
    code: "product_transfer_other_operator",
    class: RefusalClass::Caller,
    message: "product transfer requires the same configured operator",
};

/// A content qualification is named that is not published at the exact
/// coordinate.
pub const CONTENT_QUALIFICATION_NOT_PUBLISHED: CallerRefusal = CallerRefusal {
    code: "content_qualification_not_published",
    class: RefusalClass::Conflict,
    message: "content qualification is not published at the exact coordinate",
};

/// A service that only a running daemon serves is called with the daemon down.
pub const SERVICE_REQUIRES_DAEMON: CallerRefusal = CallerRefusal {
    code: "service_requires_daemon",
    class: RefusalClass::Caller,
    message: "this service is served only by a running daemon",
};

/// A service that only a stopped node serves is called while the daemon is
/// live.
pub const SERVICE_REQUIRES_STOPPED_NODE: CallerRefusal = CallerRefusal {
    code: "service_requires_stopped_node",
    class: RefusalClass::Caller,
    message: "this service is served only while the node is stopped",
};

/// A different testimony or acceptance policy is offered for a coordinate that
/// already holds an acceptance. The app's own error carries the same code with
/// a text that names the coordinate and the incumbent acceptance (both are
/// content hashes), which a fixed text cannot.
pub const ACCEPTED_TESTIMONY_IMMUTABLE: CallerRefusal = CallerRefusal {
    code: "accepted_testimony_immutable",
    class: RefusalClass::Conflict,
    message: "a different remote qualification testimony or acceptance policy is already accepted at this coordinate; re-qualification at the origin is the remedy",
};

/// A restore names a snapshot the observed head does not descend from.
pub const RESTORE_SNAPSHOT_NOT_IN_HISTORY: CallerRefusal = CallerRefusal {
    code: "restore_snapshot_not_in_history",
    class: RefusalClass::Caller,
    message: "the snapshot to restore is not in the history of the head the request observed",
};

/// A restore walk reaches a parent this node no longer holds.
pub const RESTORE_HISTORY_INCOMPLETE: CallerRefusal = CallerRefusal {
    code: "restore_history_incomplete",
    class: RefusalClass::Conflict,
    message: "the project's history is missing a snapshot, so the restore target cannot be reached; it may have been pruned",
};

/// A restore walk would visit more snapshots than the node's configured limit.
pub const RESTORE_HISTORY_LIMIT_EXCEEDED: CallerRefusal = CallerRefusal {
    code: "restore_history_limit_exceeded",
    class: RefusalClass::Configuration,
    message: "the project's history is longer than this node's restore walk limit",
};

/// A branch whose anchor cannot be used as a branch point: another owner's,
/// absent, in another project or chain. One code for all of them, so the
/// answer says nothing about which.
pub const BRANCH_ANCHOR_UNAVAILABLE: CallerRefusal = CallerRefusal {
    code: "branch_anchor_unavailable",
    class: RefusalClass::Caller,
    message: "the anchor cannot be used as a branch point",
};

/// A branch whose anchor's thread recorded no project snapshot at its launch.
pub const BRANCH_ANCHOR_NO_BASE: CallerRefusal = CallerRefusal {
    code: "branch_anchor_no_base",
    class: RefusalClass::Conflict,
    message: "the anchor's thread recorded no project snapshot at its launch, so there is no point to branch from",
};

/// A branch whose base is not in the project head's history.
pub const BRANCH_BASE_NOT_IN_HISTORY: CallerRefusal = CallerRefusal {
    code: "branch_base_not_in_history",
    class: RefusalClass::Conflict,
    message: "the anchor's launch snapshot is not in the project's history",
};

/// A branch by a key that may not advance the project's head.
pub const BRANCH_NOT_PROJECT_OWNER: CallerRefusal = CallerRefusal {
    code: "branch_not_project_owner",
    class: RefusalClass::Caller,
    message: "only a key that acts for the project's owner may branch from a point in its history",
};

/// A restore by a key that does not act for the project's owner.
pub const RESTORE_NOT_OWNER: CallerRefusal = CallerRefusal {
    code: "restore_not_owner",
    class: RefusalClass::Caller,
    message: "only the project's owner may restore an earlier snapshot",
};

/// A restore observed a head that is no longer the project's head.
pub const PROJECT_HEAD_CONFLICT: CallerRefusal = CallerRefusal {
    code: "project_head_conflict",
    class: RefusalClass::Conflict,
    message: "the project's head is not the one the request observed; read the head again",
};

/// A restore walk meets a snapshot of a superseded layout.
pub const PROJECT_SNAPSHOT_LAYOUT_SUPERSEDED: CallerRefusal = CallerRefusal {
    code: "project_snapshot_layout_superseded",
    class: RefusalClass::Caller,
    message: "a snapshot in the project's history is in a layout this node no longer reads; capture the project again",
};

/// A tree to import or capture has more entries than the node's limit.
pub const EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED: CallerRefusal = CallerRefusal {
    code: "external_content_entry_limit_exceeded",
    class: RefusalClass::Caller,
    message: "the tree has more entries than the node's external-content entry limit allows",
};

/// A tree to import or capture is deeper than the node's limit.
pub const EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED: CallerRefusal = CallerRefusal {
    code: "external_content_depth_limit_exceeded",
    class: RefusalClass::Caller,
    message: "the tree has more directory levels than the node's external-content depth limit allows",
};

/// The remote a push or restore talks to does not report the project owner it
/// resolves for this node.
pub const REMOTE_OWNER_UNREPORTED: CallerRefusal = CallerRefusal {
    code: "remote_owner_unreported",
    class: RefusalClass::Configuration,
    message: "the remote did not report the project owner it resolves for this node",
};

/// A bounded worker session or its aggregate budget has passed its deadline,
/// so no further contact is admitted.
pub const BUDGET_EXHAUSTED: CallerRefusal = CallerRefusal {
    code: "budget_exhausted",
    class: RefusalClass::Conflict,
    message: "the session's lifetime or its aggregate execution deadline has passed",
};

/// Every declared refusal.
pub const ALL: &[CallerRefusal] = &[
    VAULT_STORE_REFUSED,
    PROJECT_SCHEDULES_NEED_SCHEDULER,
    QUALIFIED_PRODUCT_NOT_RECEIVED,
    QUALIFICATION_ATTESTATION_HASH_MISMATCH,
    ATTESTATION_NOT_PRODUCT_QUALIFICATION,
    ATTESTATION_NOT_CONTENT_QUALIFICATION,
    LARGE_OBJECT_CHUNK_OUT_OF_ORDER,
    CONTENT_QUALIFICATION_NOT_PUBLISHED,
    SERVICE_REQUIRES_DAEMON,
    SERVICE_REQUIRES_STOPPED_NODE,
    ACCEPTED_TESTIMONY_IMMUTABLE,
    PUBLICATION_ROOT_NOT_STAGED,
    UPLOAD_CAPABILITY_OTHER_PRINCIPAL,
    LARGE_OBJECT_CHUNK_HASH_MISMATCH,
    PRODUCT_TRANSFER_OTHER_OPERATOR,
    RESTORE_SNAPSHOT_NOT_IN_HISTORY,
    RESTORE_HISTORY_INCOMPLETE,
    RESTORE_HISTORY_LIMIT_EXCEEDED,
    RESTORE_NOT_OWNER,
    BRANCH_ANCHOR_UNAVAILABLE,
    BRANCH_ANCHOR_NO_BASE,
    BRANCH_BASE_NOT_IN_HISTORY,
    BRANCH_NOT_PROJECT_OWNER,
    PROJECT_HEAD_CONFLICT,
    PROJECT_SNAPSHOT_LAYOUT_SUPERSEDED,
    EXTERNAL_CONTENT_ENTRY_LIMIT_EXCEEDED,
    EXTERNAL_CONTENT_DEPTH_LIMIT_EXCEEDED,
    REMOTE_OWNER_UNREPORTED,
    BUDGET_EXHAUSTED,
    RESUME_PROJECT_NOT_ADMITTED,
    PARENT_CANNOT_ADMIT_CHILD,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_declared_once_with_a_fixed_text() {
        let mut codes: Vec<&str> = ALL.iter().map(|refusal| refusal.code).collect();
        codes.sort_unstable();
        let before = codes.len();
        codes.dedup();
        assert_eq!(before, codes.len(), "two refusals share a code");
        for refusal in ALL {
            assert!(!refusal.message.is_empty(), "{}", refusal.code);
            assert!(
                !refusal.message.contains('/'),
                "{} names a path",
                refusal.code
            );
        }
    }

    #[test]
    fn each_class_has_one_status() {
        assert_eq!(RefusalClass::Caller.status(), 400);
        assert_eq!(RefusalClass::Configuration.status(), 422);
        assert_eq!(RefusalClass::Conflict.status(), 409);
        assert_eq!(RefusalClass::NodeFault.status(), 500);
    }

    #[test]
    fn a_refusal_is_found_under_context() {
        let error = VAULT_STORE_REFUSED
            .into_error()
            .context("a private detail for the log");
        assert_eq!(CallerRefusal::in_chain(&error), Some(&VAULT_STORE_REFUSED));
        assert!(CallerRefusal::in_chain(&anyhow::anyhow!("plain")).is_none());
    }
}
