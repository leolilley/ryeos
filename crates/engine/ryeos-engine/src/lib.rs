/// Owner token carried by the secure temporaries this crate publishes.
pub(crate) const ENGINE_TEMP_PURPOSE: lillux::TempPurpose = lillux::TempPurpose::new("engine");

pub mod authority;
pub mod boot_validation;
pub mod bundle_requirement;
pub mod caller_refusal {
    //! The refusal carrier lives in `ryeos-state`, below the engine, so
    //! refusals raised there reach the dispatch layer as the same type.
    pub use ryeos_state::caller_refusal::*;
}
pub mod composers;
pub mod config_loading;
pub mod contracts;
pub mod control_directory;
pub mod dispatch;
pub mod effective_validators;
pub mod engine;
pub mod env_probe;
pub mod error;
pub mod execution_contract;
pub mod execution_evidence;
pub mod execution_workspace;
pub mod handlers;
pub mod history_policy;
pub mod hooks;
pub mod identity;
pub mod installed_recording_depths;
pub mod item_display_name;
pub mod item_resolution;
pub mod launch;
pub mod lifecycle;
pub mod method_call;
pub mod method_wire;
mod parser_overlay_cache;
pub mod parsers;
pub mod principal_contract;
pub mod project_content;
pub mod protocol_vocabulary;
pub mod recorded_callee_findings;
pub mod registry;
pub mod role_source;
pub mod roots;
pub mod route_fixed_params;
pub mod route_raw;
pub mod runtime;
pub mod scheduled_fire_context;
pub mod scope;
pub mod source_closure;
pub mod structured_session_profile;

// The grouped modules above nest this crate physically; these re-exports pin
// every pre-grouping public path, so no caller inside or outside the crate
// observes the move.
pub use authority::{capability_cover, isolation, protocols, trust};
pub use identity::{
    canonical_ref, content_dependencies, effective_program, external_content, external_realization,
    resolution,
};
pub use launch::{
    execution_policy, launch_config, launch_envelope_types, launch_preparers, plan_builder,
    subprocess_spec,
};
pub use registry::{
    binary_resolver, executor_resolution, inventory, kind_registry, runtime_registry,
};

#[doc(hidden)]
pub mod test_support;
pub mod work_tally;

/// The working directory name used in all three spaces.
/// Every space follows: `base_path / AI_DIR / {kind_directory} / {item_id}`
pub const AI_DIR: &str = ".ryeos";

/// Path under `AI_DIR` where kind schema YAML files live.
pub const KIND_SCHEMAS_DIR: &str = "node/engine/kinds";

// X-90 throwaway: whole-repository timing proof, not for merge.
