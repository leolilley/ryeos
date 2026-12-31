//! RyeOS UI core.
//!
//! RyeOS is the WASM-led browser UI model. Rust owns RyeOS product state,
//! reducers, semantic view models, and platform effects. Browser
//! JavaScript owns adapters for fetch/EventSource/DOM and returns
//! events/effect results to this core.

pub mod admission_operation;
pub mod attachment;
pub mod binding;
pub mod binding_context;
pub mod cold_replay;
pub mod composition_completion;
pub mod composition_delta;
pub mod composition_identity;
pub mod composition_lens;
pub mod composition_operation;
pub mod composition_replay;
#[cfg(test)]
mod composition_subject_inputs_tests;
pub mod composition_subjects;
pub mod content;
pub mod dto;
pub mod effect;
pub mod event;
pub mod field;
pub mod field_layout;
pub mod form;
pub mod hero;
pub mod keymap;
pub mod layout_preferences;
pub mod local_projection;
pub mod model;
pub mod presentation_initialization;
pub mod presentation_state;
pub mod read_envelope;
pub mod reducer;
mod reproof;
pub mod seat;
pub mod seat_digest;
pub mod seat_project;
pub mod source_key;
mod status_words;
#[cfg(test)]
mod surface_discovery_tests;
pub mod timeline;
#[cfg(test)]
mod timeline_correction_tests;
#[cfg(test)]
mod timeline_integration_tests;
pub mod tokenize;
pub mod transfer_cancellation_proof_frame;
mod transfer_capture;
pub mod transfer_export;
pub mod transfer_freeze;
pub mod transfer_projection;
pub mod transfer_proof_frame;
pub mod transfer_reservation;
pub mod view_model;

pub use admission_operation::{
    UiCompletedPresentationOperation, UiPreparedAdmissionOperation,
    UiPreparedPresentationOperation, UiPreparedPresentationOperationBody,
    UiPresentationOperationKind,
};
pub use binding::{
    UiBindingAttachment, UiBindingAttachmentCoordinate, UiBindingCoordinate, UiBindingPayload,
    UiBindingRequest, UiBindingRequestBounds, UiBindingRequestError, UiBindingRouteContext,
    UiBindingSubject, UiEffectivePosture, UiInvocationRequest, UiObservedPresentationProducer,
    UiPresentationMembership, UiPresentationProducer, UiPresentationProducerObservation,
    UiSeatControlPredecessor, UiSeatControlRequest, UiSeatProducerClaim, UiSurfaceMembership,
};
pub use content::{ProjectedRecord, SourceBinding, ViewBinding};
pub use effect::{
    RyeosEffect, RyeosEffectKind, RyeosEffectOutcome, RyeosEffectResult, RyeosEffectResultKind,
    RyeosUiError,
};
pub use event::{
    RyeosEvent, RyeosFilterField, RyeosRenameTarget, RyeosTransportChannel,
    RyeosTransportFreshness, RyeosUiEvent, RyeosUiIntent,
};
pub use field::{RyeosFieldVm, project_field};
pub use keymap::{
    RyeosKey, RyeosKeyCommand, RyeosKeyContext, RyeosKeyEvent, RyeosKeyModifiers, ryeos_key_command,
};
pub use model::{
    BrowserSession, BrowserViewport, RyeosCore, RyeosEnvelope, RyeosTransportChannelState,
    RyeosTransportState,
};
pub use reproof::AuthenticatedReproofGuard;
pub use seat::{InputRoute, InvokeTemplate, SeatEvent, SeatEventKind, SeatFold, SeatLog};
pub use seat_digest::{SeatPayloadDigestError, seat_payload_digest};
pub use seat_project::{UiSeatAbsence, UiSeatProject, UiSeatProjectChip};
pub use source_key::{RyeosSourceChannel, RyeosSourceInstanceKey};
pub use timeline::{RyeosLiveDelta, RyeosTimelineEntryVm};
pub use tokenize::{InputLine, TokenizeError, classify_line};
pub use view_model::RyeosViewModel;
