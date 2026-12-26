//! A refusal to start that comes from what the node's files say.
//!
//! A start that fails because a file the node reads says something the node
//! will not act on (a role edited by hand and never logged, a policy section
//! written for an older schema, a document in a form this release does not
//! read) fails the same way again until a person changes the file. Carrying
//! one of these in an error's chain is how the failing site says so: the
//! daemon records the refusal, stops its supervisor from restarting it, and
//! leaves the next explicit start free to try again. A read or I/O error is
//! never one of these, because the same files may read fine the next time.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

/// The code and the full text of one such refusal. The text begins with the
/// code and carries the line that names the cure.
#[derive(Clone)]
pub struct StartupRefused {
    code: String,
    message: String,
    cause: Option<Arc<dyn Any + Send + Sync>>,
}

impl StartupRefused {
    /// `message` is shown as it is, so it must begin with `code` and say what
    /// to do next.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            cause: None,
        }
    }

    /// The refusal a site's own typed error already is: shown with that
    /// error's text and still readable as that error through [`Self::cause`].
    /// The shown text begins with `code`: `error`'s own text when it already
    /// does, otherwise `code: ` and then that text.
    pub fn from_error<E>(code: impl Into<String>, error: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let code = code.into();
        let text = error.to_string();
        let message = if text.starts_with(&code) {
            text
        } else {
            format!("{code}: {text}")
        };
        Self {
            code,
            message,
            cause: Some(Arc::new(error)),
        }
    }

    /// The typed error this refusal was made from, when it was made from an `E`.
    pub fn cause<E: 'static>(&self) -> Option<&E> {
        self.cause.as_deref().and_then(|cause| cause.downcast_ref())
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    /// The text a refused start shows (the daemon's exit record, and so
    /// `ryeos node status`): the refusal's own text, which begins with its
    /// code, whatever context the error was wrapped in on its way up; any other
    /// error shows its whole chain.
    pub fn shown(error: &anyhow::Error) -> String {
        match Self::find(error) {
            Some(refusal) => refusal.message.clone(),
            None => format!("{error:#}"),
        }
    }

    /// The refusal anywhere in `error`'s chain, if there is one.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl fmt::Debug for StartupRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StartupRefused")
            .field("code", &self.code)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for StartupRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for StartupRefused {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_found_through_context_and_shows_its_own_text() {
        let error = anyhow::Error::new(StartupRefused::new(
            "fixture_code",
            "fixture_code: the file says X; edit it",
        ))
        .context("settle before serving");
        let found = StartupRefused::find(&error).expect("found through the context");
        assert_eq!(found.code(), "fixture_code");
        assert!(format!("{error:#}").contains("fixture_code: the file says X; edit it"));
    }

    #[test]
    fn a_refusal_made_from_a_typed_error_shows_its_text_and_gives_it_back() {
        #[derive(Debug, PartialEq)]
        struct Typed(&'static str);
        impl fmt::Display for Typed {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "typed_code: {}", self.0)
            }
        }
        impl std::error::Error for Typed {}
        let error = anyhow::Error::new(StartupRefused::from_error("typed_code", Typed("x")));
        assert_eq!(error.to_string(), "typed_code: x");
        let bare = StartupRefused::from_error("other_code", Typed("y"));
        assert_eq!(bare.to_string(), "other_code: typed_code: y");
        let found = StartupRefused::find(&error).unwrap();
        assert_eq!(found.cause::<Typed>(), Some(&Typed("x")));
        assert!(found.cause::<std::io::Error>().is_none());
    }

    #[test]
    fn the_shown_text_of_a_refusal_begins_with_its_code_through_any_context() {
        let error = anyhow::Error::new(StartupRefused::new(
            "fixture_code",
            "fixture_code: the file says X; edit it",
        ))
        .context("settle authority acts")
        .context("start");
        assert_eq!(
            StartupRefused::shown(&error),
            "fixture_code: the file says X; edit it"
        );
        let plain = anyhow::anyhow!("read failed").context("settle");
        assert_eq!(StartupRefused::shown(&plain), "settle: read failed");
    }

    #[test]
    fn an_io_error_is_not_a_refusal() {
        let error = anyhow::Error::new(std::io::Error::other("read failed")).context("settle");
        assert!(StartupRefused::find(&error).is_none());
    }
}
