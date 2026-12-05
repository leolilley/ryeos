pub mod accounting;
pub mod approval_ceiling;
pub mod authorization;
pub mod bundle_publication;
pub mod bundle_staging;
pub mod candidate_integration;
pub mod client_address;
pub mod command_registration;
pub mod event_storage;
pub mod execution;
pub mod external_content;
pub mod host_access;
pub mod hosted;
pub mod ingest_ignore;
pub mod isolation;
pub mod launch_trust;
pub mod maintenance;
pub mod membership;
pub mod native_capacity;
pub mod object_closure;
pub mod persistent_sessions;
pub mod provider_environment;
pub mod public_routes;
pub mod publication;
pub mod publication_lane;
pub mod read_disclosure;
pub mod recipients;
pub mod sealed_vault_names;
pub mod thread_attachments;
pub mod thread_history;
pub mod ui_browser_sessions;
pub mod ui_inspection;

/// How one section type judges whether a node's body grants more than the
/// shipped profile's body: true when it does.
pub type WideningJudge = fn(shipped: &serde_json::Value, node: &serde_json::Value) -> bool;

/// The widening judge of a section, or `None` for a section type that
/// declares none; such a section's difference is reported without a verdict.
pub fn widening_judge(section: &str) -> Option<WideningJudge> {
    match section {
        launch_trust::SECTION_NAME => Some(launch_trust::widens),
        command_registration::SECTION_NAME => Some(command_registration::widens),
        _ => None,
    }
}
