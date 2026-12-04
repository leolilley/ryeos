//! Protocol descriptors + registry — the `protocol` kind.
//!
//! Protocol descriptors are bundle-shipped, signed YAML items declaring
//! a wire contract a subprocess terminator must speak. Loaded by
//! `ProtocolRegistry::load_base` via the Layer-1 raw signed-YAML loader;
//! never goes through the protocol-aware dispatch path.
//!
//! Composes only from the closed vocabulary in `protocol_vocabulary`.
//! Adding a new vocabulary primitive is a daemon code change, not a
//! protocol-descriptor change.

pub mod builder;
pub mod descriptor;
pub mod registry;
pub mod selection;

pub use builder::{
    BuildError, BuildRequest, CallbackBindings, build_method_call_stdin, build_subprocess_spec,
};
pub use descriptor::{
    CapturedCompatibleCallback, PersistentSessionChannel, PersistentSessionCleanupAuthority,
    PersistentSessionFraming, PersistentSessionProtocol, ProtocolDescriptor, ProtocolHolding,
    QualificationCallbackAuthority, validate_method_runtime_protocol,
    validate_persistent_session_protocol, validate_protocol_holding,
};
pub use registry::{
    ProtocolError, ProtocolRegistry, VerifiedProtocol, admit_delegated_worker_recording_depth,
    admit_recording_depth, admit_runtime_recording_depth, composed_recording_depths,
    item_recording_depths, named_execution_protocols, validate_admitted_protocol_descriptor,
};
pub use selection::{
    SelectedProtocol, project_node_filesystem_authority_ceiling, require_holding_met,
    select_listed_protocol, select_protocol, select_subprocess_protocol,
};

/// Protocol ABI version this engine supports.
/// Distinct from handler and runtime ABI versions.
pub const SUPPORTED_PROTOCOL_ABI_VERSION: &str = "v1";
