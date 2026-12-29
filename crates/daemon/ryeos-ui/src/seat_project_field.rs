//! The project a project-reading UI service reads, named by its request's
//! `project_path` field: the one value the service gate judged the owner of
//! (`owner: { record_kind: project, request_field: [project_path] }`) and
//! the one the handler opens.
//!
//! On a seat call the compiled dispatch fills the field with the seat's bound
//! project and refuses a different value before the gate runs; the handler
//! then reads that project through the seat's retained directory. On a
//! direct call the field is the caller's to give: the gate judged the owner
//! of the project it names, and the handler opens the checkout the gate's
//! resolver resolved, the canonical path of a registered project.

use std::path::{Path, PathBuf};

use ryeos_app::handler_error::{HandlerError, typed_refusal};
use ryeos_app::state::AppState;
use serde_json::Value;

use crate::seat_auth::{RetainedProjectAccess, SeatCaller};

/// The request field a project-reading service names its project in.
pub(crate) const PROJECT_FIELD: &str = "project_path";

/// The record kind a project-reading service's owner declaration names.
pub(crate) const PROJECT_RECORD_KIND: &str = "project";

/// The project a call reads, from the field the gate judged.
pub(crate) enum ReadProject {
    /// The seat's bound project, through its retained directory, with the
    /// path the field named (the seat's validated project identity).
    Seat {
        access: RetainedProjectAccess,
        identity: PathBuf,
    },
    /// A registered checkout a direct caller named, canonical, opened.
    Named {
        canonical: PathBuf,
        directory: lillux::PinnedDirectory,
    },
    /// The call names no project.
    None,
}

impl ReadProject {
    /// The path a read resolves under: the seat's retained directory's
    /// descriptor path, or the named checkout.
    pub(crate) fn path(&self) -> Option<&Path> {
        match self {
            Self::Seat { access, .. } => Some(access.path()),
            Self::Named { canonical, .. } => Some(canonical),
            Self::None => None,
        }
    }

    /// The project the field named, as the gate judged it.
    pub(crate) fn identity(&self) -> Option<&Path> {
        match self {
            Self::Seat { identity, .. } => Some(identity),
            Self::Named { canonical, .. } => Some(canonical),
            Self::None => None,
        }
    }

    /// The seat's retained project access, on a seat call.
    pub(crate) fn seat_access(&self) -> Option<&RetainedProjectAccess> {
        match self {
            Self::Seat { access, .. } => Some(access),
            _ => None,
        }
    }

    /// A handle on the project's directory.
    pub(crate) fn directory(&self) -> anyhow::Result<Option<lillux::PinnedDirectory>> {
        match self {
            Self::Seat { access, .. } => access.try_clone_directory().map(Some),
            Self::Named { directory, .. } => directory.try_clone().map(Some),
            Self::None => Ok(None),
        }
    }
}

fn mismatch(message: &str) -> HandlerError {
    HandlerError::Structured {
        code: "seat_project_mismatch".to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": message,
            "error_code": "seat_project_mismatch",
        }),
    }
}

fn no_project_bound() -> HandlerError {
    typed_refusal(
        "no_project_bound",
        403,
        "no_project_bound: no project is bound to this invocation",
    )
}

/// The field's value, `None` when absent or null.
fn named(params: &Value) -> Result<Option<&str>, HandlerError> {
    match params.get(PROJECT_FIELD) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(path)) if !path.is_empty() => Ok(Some(path)),
        Some(_) => Err(HandlerError::BadRequest(format!(
            "`{PROJECT_FIELD}` must be a non-empty path"
        ))),
    }
}

/// Whether a service item declares its owner by the project its request
/// names, so the compiled dispatch fills the field.
pub(crate) fn reads_named_project(
    metadata_extra: &std::collections::HashMap<String, Value>,
) -> bool {
    matches!(
        ryeos_app::service_owner::extract_service_owner(metadata_extra),
        Ok(ryeos_app::service_owner::ServiceOwner::Record { record_kind, request_fields, .. })
            if record_kind == PROJECT_RECORD_KIND
                && request_fields.iter().any(|field| field == PROJECT_FIELD)
    )
}

/// Fill the field of a seat call with the seat's bound project (`bound`,
/// its validated query identity), before the gate judges it. A value the
/// caller gave that differs is refused, typed; a seat with no project bound
/// is refused any value.
pub(crate) fn fill_seat_project(
    params: &mut Value,
    bound: Option<&Path>,
) -> Result<(), HandlerError> {
    let given = named(params)?.map(PathBuf::from);
    match (bound, given) {
        (Some(bound), Some(given)) if given == bound => Ok(()),
        (Some(_), Some(_)) => Err(mismatch(
            "the request names a project other than the one this seat is bound to",
        )),
        (Some(bound), None) => {
            let Some(map) = params.as_object_mut() else {
                return Err(HandlerError::BadRequest("request must be an object".into()));
            };
            map.insert(
                PROJECT_FIELD.to_owned(),
                Value::String(bound.to_string_lossy().into_owned()),
            );
            Ok(())
        }
        (None, Some(_)) => Err(no_project_bound()),
        (None, None) => Ok(()),
    }
}

/// Take the field from `params` and open the project it names, as the gate
/// judged it. A seat call must carry exactly its bound project (the
/// dispatch filled it); a direct call names a registered checkout or none.
pub(crate) fn take_read_project(
    caller: &SeatCaller,
    state: &AppState,
    params: &mut Value,
) -> Result<ReadProject, HandlerError> {
    let given = named(params)?.map(str::to_owned);
    if let Some(map) = params.as_object_mut() {
        map.remove(PROJECT_FIELD);
    }
    match caller {
        SeatCaller::Attachment(_) => {
            let bound = caller.project_query_identity()?;
            match (caller.project_access()?, bound, given) {
                (Some(access), Some(bound), Some(given)) if Path::new(&given) == bound => {
                    Ok(ReadProject::Seat {
                        access,
                        identity: bound,
                    })
                }
                (Some(_), _, _) => Err(mismatch(
                    "the request does not name the project this seat is bound to",
                )),
                (None, _, None) => Ok(ReadProject::None),
                (None, _, Some(_)) => Err(no_project_bound()),
            }
        }
        SeatCaller::Direct { .. } => {
            let Some(given) = given else {
                return Ok(ReadProject::None);
            };
            open_registered(state, &given)
        }
    }
}

/// [`take_read_project`] for a service that reads only a seat's bound
/// project and never opens a path a direct caller names: a direct call that
/// names one is refused.
pub(crate) fn take_seat_project(
    caller: &SeatCaller,
    state: &AppState,
    params: &mut Value,
) -> Result<ReadProject, HandlerError> {
    if matches!(caller, SeatCaller::Direct { .. }) && named(params)?.is_some() {
        return Err(HandlerError::BadRequest(format!(
            "this service reads only a seat's bound project; a direct call names no `{PROJECT_FIELD}`"
        )));
    }
    take_read_project(caller, state, params)
}

/// The registered checkout `given` names, read by the one read the gate's
/// `project` resolver uses. A path that exposes the node's own app root is
/// refused whether or not it is registered; a path that is not canonical is
/// refused typed; one that does not resolve or that no registration lists
/// is not found.
fn open_registered(state: &AppState, given: &str) -> Result<ReadProject, HandlerError> {
    use ryeos_app::live_project_path::{NamedCheckout, read_named_checkout};
    // A path that exposes the node's own app root is refused as such, before
    // and whatever the registry says of it.
    let resolved = std::fs::canonicalize(given).map_err(|_| HandlerError::NotFound)?;
    refuse_node_root(state, &resolved)?;
    let canonical = match read_named_checkout(state, Path::new(given))
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    {
        NamedCheckout::Registered { canonical, .. } => canonical,
        NamedCheckout::NotCanonical => return Err(not_canonical()),
        NamedCheckout::Unresolved | NamedCheckout::Unregistered => {
            return Err(HandlerError::NotFound);
        }
    };
    // Opened with no link followed: the directory at the canonical path the
    // gate judged, or nothing.
    let directory = lillux::PinnedDirectory::open(&canonical)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or(HandlerError::NotFound)?;
    Ok(ReadProject::Named {
        canonical,
        directory,
    })
}

fn refuse_node_root(state: &AppState, canonical: &Path) -> Result<(), HandlerError> {
    ryeos_app::project_root_guard::refuse_node_internal_project_root_for_app(
        canonical,
        &state.config.app_root,
    )
    .map_err(|error| HandlerError::Forbidden(format!("{error:#}")))
}

fn not_canonical() -> HandlerError {
    HandlerError::Structured {
        code: "project_path_not_canonical".to_owned(),
        status: 400,
        body: serde_json::json!({
            "error": "`project_path` must be the checkout's canonical path, with no symbolic link or `.`/`..` step",
            "error_code": "project_path_not_canonical",
        }),
    }
}

#[cfg(test)]
#[path = "seat_project_field_tests.rs"]
mod tests;
