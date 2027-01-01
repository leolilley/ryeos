pub mod accounting;
pub mod approval_ceiling;
pub mod authority_change;
pub mod authority_log;
pub mod authorization;
pub mod bundle_publication;
pub mod bundle_staging;
pub mod caller_roles;
pub mod candidate_integration;
pub mod client_address;
pub mod command_registration;
pub mod event_storage;
pub mod execution;
pub mod external_content;
pub mod host_access;
pub mod host_resources;
pub mod hosted;
pub mod ingest_ignore;
pub mod input_request;
pub mod isolation;
pub mod key_custody;
pub mod launch_trust;
pub mod maintenance;
pub mod native_capacity;
pub mod object_closure;
pub mod own_bundles;
pub mod persistent_sessions;
pub mod process_scopes;
pub mod provider_environment;
pub mod public_routes;
pub mod publication;
pub mod publication_lane;
pub mod read_disclosure;
pub mod recipients;
pub mod sealed_vault_names;
pub mod self_enrolment;
pub mod thread_attachments;
pub mod thread_history;
pub mod trace;
pub mod ui_browser_sessions;
pub mod ui_inspection;
pub mod ui_page_origin;

/// How one section type judges whether a candidate body grants more than a
/// base body: true when it does.
pub type WideningJudge = fn(base: &serde_json::Value, candidate: &serde_json::Value) -> bool;

/// What a section type declares for judging its bodies against each other.
#[derive(Clone, Copy)]
pub struct SectionJudge {
    /// Whether the candidate body grants more than the base body. A body that
    /// does not parse as the section is judged wider.
    pub widens: WideningJudge,
    /// Whether a body reads as this section well enough to be compared; the
    /// judge's wider verdict for a body that fails this is "could not be
    /// judged", not a finding about what the body grants.
    pub parses: fn(&serde_json::Value) -> bool,
    /// The body of the section when it grants nothing: the base a section
    /// absent from a node is judged against.
    pub grants_nothing: fn() -> serde_json::Value,
}

/// The judge of a section, or `None` for a section type that declares none;
/// such a section's difference is reported without a verdict.
pub fn section_judge(section: &str) -> Option<SectionJudge> {
    match section {
        launch_trust::SECTION_NAME => Some(SectionJudge {
            widens: launch_trust::widens,
            parses: launch_trust::parses,
            grants_nothing: launch_trust::grants_nothing,
        }),
        command_registration::SECTION_NAME => Some(SectionJudge {
            widens: command_registration::widens,
            parses: command_registration::parses,
            grants_nothing: command_registration::grants_nothing,
        }),
        self_enrolment::SECTION_NAME => Some(SectionJudge {
            widens: self_enrolment::widens,
            parses: self_enrolment::parses,
            grants_nothing: self_enrolment::grants_nothing,
        }),
        caller_roles::SECTION_NAME => Some(SectionJudge {
            widens: caller_roles::widens,
            parses: caller_roles::parses,
            grants_nothing: caller_roles::grants_nothing,
        }),
        public_routes::SECTION_NAME => Some(SectionJudge {
            widens: public_routes::widens,
            parses: public_routes::parses,
            grants_nothing: public_routes::grants_nothing,
        }),
        ui_browser_sessions::SECTION_NAME => Some(SectionJudge {
            widens: ui_browser_sessions::widens,
            parses: ui_browser_sessions::parses,
            grants_nothing: ui_browser_sessions::grants_nothing,
        }),
        native_capacity::SECTION_NAME => Some(SectionJudge {
            widens: native_capacity::widens,
            parses: native_capacity::parses,
            grants_nothing: native_capacity::grants_nothing,
        }),
        _ => None,
    }
}
