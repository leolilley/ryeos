//! The fresh act a person's own signed request carries into the one service
//! step it names.
//!
//! An ingress that authenticated a request sets it on the request's context,
//! and the in-process service step of that request's root item is the only
//! place it is turned back into the context's fresh act. Everything else the
//! request starts (a run, a hop to another item, a method, a callback child)
//! is nested work and never receives it.

/// The person's own request, kept apart from the context's fresh act so that
/// nothing reads it by accident.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootFreshAct {
    request_digest: Option<String>,
}

impl RootFreshAct {
    pub(crate) fn new(request_digest: Option<String>) -> Self {
        Self { request_digest }
    }

    pub(crate) fn into_request_digest(self) -> Option<String> {
        self.request_digest
    }
}
