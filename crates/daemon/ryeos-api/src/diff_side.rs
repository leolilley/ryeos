//! One side of a `tree/diff` or `blob/diff`: a root and the project snapshot
//! the side compares.
//!
//! A side names a typed read root, and optionally a snapshot digest. With no
//! digest a `project_head` root means its head, as for `tree/list`. With one,
//! the digest must be an object reachable under the same root, judged by the
//! one scope check every root read makes (`resolve_scope` and
//! `require_objects_in_scope`): a worker's candidate is reached through its
//! `placement` root, a run's result through its `thread_result` root, and
//! neither reads the store freely. A refusal names the side that caused it.

use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::objects_read_scope::{
    ReadRoot, project_head_snapshot, require_objects_in_scope, resolve_scope, root_required,
};

/// Which of the two compared roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    From,
    To,
}

impl Which {
    pub fn name(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::To => "to",
        }
    }
}

/// One side as the request writes it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Side {
    #[serde(default)]
    pub root: Option<ReadRoot>,
    /// A project snapshot digest reachable under `root`; absent means the
    /// head of a `project_head` root.
    #[serde(default)]
    pub snapshot: Option<String>,
}

/// A structured refusal gains the side it came from; any other error is
/// passed on as it is.
pub fn on_side(which: Which, error: HandlerError) -> HandlerError {
    match error {
        HandlerError::Structured {
            code,
            status,
            mut body,
        } => {
            if let Some(map) = body.as_object_mut() {
                map.insert("side".to_owned(), which.name().into());
            }
            HandlerError::Structured { code, status, body }
        }
        other => other,
    }
}

/// The project snapshot digest `side` compares, after the root's scope check.
pub fn resolve_snapshot(
    which: Which,
    side: Option<Side>,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<String, HandlerError> {
    let Some(Side { root, snapshot }) = side else {
        return Err(on_side(which, root_required("a diff")));
    };
    let root = root.ok_or_else(|| on_side(which, root_required("a diff")))?;
    match snapshot {
        Some(digest) => {
            if !lillux::valid_hash(&digest) || digest.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(on_side(
                    which,
                    typed_refusal(
                        "diff_snapshot_invalid",
                        400,
                        "the `snapshot` is not a canonical lower-case digest",
                    ),
                ));
            }
            let scope = resolve_scope(&root, ctx, state).map_err(|e| on_side(which, e))?;
            require_objects_in_scope(&scope, &root, std::slice::from_ref(&digest))
                .map_err(|e| on_side(which, e))?;
            Ok(digest)
        }
        None => {
            if !matches!(root, ReadRoot::ProjectHead { .. }) {
                return Err(on_side(
                    which,
                    typed_refusal(
                        "diff_snapshot_required",
                        400,
                        "only a `project_head` root can be compared without naming a \
                         `snapshot`; name the snapshot digest to compare under this root",
                    ),
                ));
            }
            project_head_snapshot(&root, ctx, state)
                .map_err(|e| on_side(which, e))?
                .ok_or_else(|| on_side(which, crate::handlers::tree_list::head_absent()))
        }
    }
}
