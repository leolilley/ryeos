//! Parsers as tools — subprocess-dispatched via `HandlerRegistry`.
//!
//! Parsers are a kind. Descriptors live at `.ryeos/parsers/**/*.yaml` and
//! are addressed by canonical refs of the form `parser:ryeos/core/...`.
//! The kind identity is implicit from location — there is no
//! discriminator field on the descriptor.
//!
//! Each descriptor names a `handler:ryeos/core/<name>` ref; the
//! `ParserDispatcher` resolves that through `HandlerRegistry` and
//! spawns the handler binary through the immutable node isolation. There are no in-process native
//! parser handlers in the engine anymore.
//!
//! Bootstrap order (cycle break):
//!   trust store → kind schemas (raw signed YAML loader)
//!     → parser descriptors (raw signed YAML loader, NOT through
//!       the normal tool-kind parser path — would be circular)
//!     → handler registry (signed binaries on disk)
//!     → composer registry
//!     → boot validator
//!     → ready

pub mod descriptor;
pub mod dispatcher;
pub mod registry;
mod result_cache;

#[cfg(test)]
pub(crate) mod test_helpers;

pub use descriptor::{ParserCachePolicy, ParserDescriptor};
pub use dispatcher::ParserDispatcher;
pub use registry::{DuplicateRef, ParserRegistry};
pub use result_cache::ParseResultCache;
