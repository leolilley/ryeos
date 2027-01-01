//! Per-endpoint service handler modules.
//!
//! Each submodule exports a typed `Request`, an async `handle()` body,
//! and a `DESCRIPTOR: ServiceDescriptor` registry record. `ALL` is the
//! canonical list consumed by `build_service_registry()` at daemon startup.
//!
//! Former in-process services `fetch`, `verify`, and
//! `identity/public_key` have been converted to external tools
//! (`tool:ryeos/core/fetch`, `tool:ryeos/core/verify`,
//! `tool:ryeos/core/identity/public_key`). Their handler modules have
//! been deleted; the tool YAMLs invoke `bin:ryeos-core-tools`.

use crate::registry::ServiceDescriptor;

pub mod accounting_summary;
pub mod admission_attestations_for_subject;
pub mod admission_claim;
mod admission_claim_act;
pub mod admission_status;
pub mod admission_submit;
pub mod admission_token;
pub mod authority_log_read;
pub mod authorize_client;
pub mod authorize_key;
pub mod blob_diff;
pub mod blob_read;
pub mod bundle_catalog;
pub mod bundle_catalog_publish;
pub mod bundle_export;
pub mod bundle_install;
pub mod bundle_list;
pub mod bundle_pull;
pub mod bundle_release;
pub(crate) mod bundle_release_execution;
pub mod bundle_remove;
pub mod bundle_smoke;
pub mod bundle_stage_clear;
pub mod bundle_stage_plan;
pub mod bundle_verify;
pub mod commands_dispatch;
pub mod commands_get;
pub mod commands_list;
pub mod commands_submit;
pub mod commands_wait;
pub mod credential_profiles;
pub mod dedicated_sessions;
pub mod end_grant;
pub mod endorsements;
pub mod events_chain_replay;
pub mod events_replay;
pub mod external_content_accept_qualification_testimony;
pub mod external_content_activate;
pub mod external_content_activation;
pub mod external_content_bind;
pub mod external_content_export_qualification_testimony;
pub mod external_content_import;
pub mod external_content_product_accept;
pub mod external_content_product_offer;
pub mod external_content_product_push;
pub mod external_content_product_receive;
pub mod external_content_products;
pub mod external_content_rebind;
pub mod external_content_release;
pub mod external_content_scrub;
pub mod external_content_stranded;
pub mod external_content_unregister;
pub mod external_execution_candidate_program;
pub mod external_execution_channel;
pub mod external_execution_product_program;
pub mod external_execution_provider_inventory;
pub mod external_execution_settle_unknown_allocation;
pub mod external_execution_status;
pub mod federated_follow;
pub mod federation_capabilities;
pub mod federation_heads_list;
pub(crate) mod grant_acts;
pub(crate) mod grant_schedules;
pub(crate) mod grant_terms;
pub mod grants_list;
pub mod graph_replay_report;
pub mod health_status;
pub mod identity_public_key;
pub mod ingest_ignore;
#[cfg(feature = "scheduling")]
pub mod install_schedules;
pub mod items_effective;
pub mod items_list;
pub mod items_revised;
pub mod launch_cancel;
pub mod launch_status;
pub mod maintenance_gc;
#[cfg(feature = "model-provider-setup")]
pub mod model_providers_validate;
pub mod models_options;
pub mod models_routing;
pub mod models_set_routing;
pub mod node_journal;
pub mod node_locality;
pub mod node_locality_groups;
pub mod node_machine_declare;
pub mod node_machine_list;
pub mod node_machine_remove;
pub mod node_status;
pub mod objects_closure_describe;
pub mod objects_closure_get;
pub mod objects_get;
pub mod objects_has;
pub mod objects_put;
pub mod objects_stage_chunk;
pub mod offline_operations;
pub(crate) mod offline_stop_declaration;
pub mod own_bundle_install;
pub mod own_bundle_remove;
pub mod product_qualification_launch;
pub mod project_apply_published;
pub mod project_apply_snapshot;
pub mod project_owner;
pub mod project_restore;
pub mod project_snapshot_status;
pub mod project_status;
pub mod publication;
pub mod push_head;
pub(crate) mod qualification_project_context;
pub mod rebuild;
pub mod records;
pub mod remote_admit;
pub mod remote_admit_principal;
pub mod remote_authorize;
pub mod remote_bind_project;
pub mod remote_bundle_install;
pub mod remote_configure;
pub mod remote_delegation;
pub mod remote_descriptor;
pub mod remote_doctor;
pub mod remote_execute;
pub mod remote_import_admitted_head;
pub mod remote_import_admitted_root;
pub mod remote_list;
pub mod remote_offline_operations;
pub mod remote_pin;
pub mod remote_project_status;
pub mod remote_pull;
pub mod remote_pull_worker_result;
pub mod remote_push;
pub mod remote_reconcile_project_head;
pub mod remote_revoke;
pub mod remote_run;
pub mod remote_status;
pub mod remote_sync_admitted_heads;
pub mod remote_sync_project_ai;
pub mod remote_thread_status;
pub mod remote_threads;
pub mod remote_vault_delete;
pub mod remote_vault_list;
pub mod remote_vault_set;
pub mod remote_worker_workflows;
pub mod renew_key;
pub mod revisions;
pub mod revoke_key;
mod revoke_pass;
#[cfg(feature = "scheduling")]
pub mod scheduler_deregister;
#[cfg(feature = "scheduling")]
pub mod scheduler_explain;
#[cfg(feature = "scheduling")]
pub mod scheduler_explain_fire;
#[cfg(feature = "scheduling")]
pub mod scheduler_list;
#[cfg(feature = "scheduling")]
pub mod scheduler_next_fires;
#[cfg(feature = "scheduling")]
pub mod scheduler_pause;
#[cfg(feature = "scheduling")]
pub mod scheduler_reauthorize;
#[cfg(feature = "scheduling")]
pub mod scheduler_register;
#[cfg(feature = "scheduling")]
pub mod scheduler_resume;
#[cfg(feature = "scheduling")]
pub mod scheduler_run_now;
#[cfg(feature = "scheduling")]
pub mod scheduler_show_fires;
pub mod self_enrol;
mod self_enrol_act;
mod self_enrol_open;
pub(crate) mod service_bounds;
pub(crate) mod stage_lane;
pub mod sync_jobs_inspect;
pub mod sync_jobs_list;
pub mod sync_table;
pub mod system_routes;
pub mod threads_attestation;
pub mod threads_cancel;
pub mod threads_chain;
pub mod threads_children;
pub mod threads_diagnostics;
pub mod threads_get;
pub mod threads_graph_state;
pub mod threads_input;
pub mod threads_list;
pub mod threads_receipts;
pub mod threads_result;
pub mod threads_run_chains;
pub mod threads_set_facet;
pub mod threads_tail;
pub mod threads_timeline;
pub mod threads_tree;
pub mod tool_env_check;
pub mod trace_branch;
pub mod trace_inspect;
pub mod tree_diff;
pub mod tree_list;
pub mod trust_list;
pub mod usage_summary;
pub mod usage_window;
pub mod vault_delete;
pub mod vault_list;
pub mod vault_set;
pub mod worker_placements;

pub(crate) fn default_list_limit() -> usize {
    50
}
pub(crate) fn default_replay_limit() -> usize {
    200
}

/// The limits each handler reads from its signed service item. A service's
/// item must declare exactly these, so a bound is always the item's number:
/// one missing, or one no handler reads, is refused when the node starts.
const DECLARED_LIMITS: &[(&str, &[&str])] = &[
    (
        events_chain_replay::DESCRIPTOR.service_ref,
        events_chain_replay::LIMITS,
    ),
    (events_replay::DESCRIPTOR.service_ref, events_replay::LIMITS),
    (
        threads_run_chains::DESCRIPTOR.service_ref,
        threads_run_chains::LIMITS,
    ),
    (
        models_set_routing::DESCRIPTOR.service_ref,
        models_set_routing::LIMITS,
    ),
    (tree_list::DESCRIPTOR.service_ref, tree_list::LIMITS),
    (tree_diff::DESCRIPTOR.service_ref, tree_diff::LIMITS),
    (blob_diff::DESCRIPTOR.service_ref, blob_diff::LIMITS),
    (blob_read::DESCRIPTOR.service_ref, blob_read::LIMITS),
    #[cfg(feature = "scheduling")]
    (
        scheduler_next_fires::DESCRIPTOR.service_ref,
        scheduler_next_fires::LIMITS,
    ),
];

/// The limits the handler of `service_ref` reads from its signed item.
pub fn declared_limits(service_ref: &str) -> &'static [&'static str] {
    DECLARED_LIMITS
        .iter()
        .find(|(declared, _)| *declared == service_ref)
        .map_or(&[], |(_, limits)| limits)
}

/// The services whose handler labels what it returns with the media types its
/// signed item declares.
const READS_MEDIA_TYPES: &[&str] = &[blob_read::DESCRIPTOR.service_ref];

/// Whether the handler of `service_ref` reads `media_types` and
/// `default_media_type` from its signed item.
pub fn reads_media_types(service_ref: &str) -> bool {
    READS_MEDIA_TYPES.contains(&service_ref)
}

pub const ALL: &[ServiceDescriptor] = &[
    admission_claim::DESCRIPTOR,
    admission_token::DESCRIPTOR,
    admission_submit::DESCRIPTOR,
    admission_status::DESCRIPTOR,
    admission_attestations_for_subject::DESCRIPTOR,
    federation_capabilities::DESCRIPTOR,
    federation_heads_list::DESCRIPTOR,
    federated_follow::DESCRIPTOR,
    health_status::DESCRIPTOR,
    identity_public_key::DESCRIPTOR,
    node_status::DESCRIPTOR,
    node_locality::DESCRIPTOR,
    node_locality_groups::DESCRIPTOR,
    node_machine_declare::DESCRIPTOR,
    node_machine_list::DESCRIPTOR,
    node_machine_remove::DESCRIPTOR,
    #[cfg(feature = "model-provider-setup")]
    model_providers_validate::DESCRIPTOR,
    system_routes::DESCRIPTOR,
    ingest_ignore::DESCRIPTOR,
    sync_table::DESCRIPTOR,
    objects_has::DESCRIPTOR,
    objects_put::DESCRIPTOR,
    objects_get::DESCRIPTOR,
    tree_list::DESCRIPTOR,
    tree_diff::DESCRIPTOR,
    blob_read::DESCRIPTOR,
    blob_diff::DESCRIPTOR,
    objects_get::ANY_DESCRIPTOR,
    objects_stage_chunk::DESCRIPTOR,
    objects_closure_describe::DESCRIPTOR,
    objects_closure_get::DESCRIPTOR,
    push_head::DESCRIPTOR,
    project_apply_published::DESCRIPTOR,
    project_apply_snapshot::DESCRIPTOR,
    project_owner::DESCRIPTOR,
    project_restore::DESCRIPTOR,
    project_status::DESCRIPTOR,
    project_snapshot_status::DESCRIPTOR,
    launch_cancel::DESCRIPTOR,
    launch_status::DESCRIPTOR,
    threads_list::DESCRIPTOR,
    items_list::DESCRIPTOR,
    threads_tree::DESCRIPTOR,
    threads_get::DESCRIPTOR,
    threads_graph_state::DESCRIPTOR,
    threads_attestation::DESCRIPTOR,
    threads_result::DESCRIPTOR,
    threads_receipts::DESCRIPTOR,
    threads_tail::DESCRIPTOR,
    threads_timeline::DESCRIPTOR,
    threads_cancel::DESCRIPTOR,
    threads_children::DESCRIPTOR,
    threads_diagnostics::DESCRIPTOR,
    threads_set_facet::DESCRIPTOR,
    commands_dispatch::DESCRIPTOR,
    commands_list::DESCRIPTOR,
    threads_chain::DESCRIPTOR,
    threads_run_chains::DESCRIPTOR,
    threads_input::DESCRIPTOR,
    accounting_summary::DESCRIPTOR,
    usage_summary::DESCRIPTOR,
    usage_window::DESCRIPTOR,
    models_options::DESCRIPTOR,
    models_routing::DESCRIPTOR,
    models_set_routing::DESCRIPTOR,
    events_replay::DESCRIPTOR,
    events_chain_replay::DESCRIPTOR,
    external_content_import::FILESYSTEM,
    external_content_import::RETAINED_RESULT,
    external_content_import::RETAINED_BINDING,
    external_content_import::RETAINED_PRODUCT,
    external_content_product_receive::DESCRIPTOR,
    external_content_product_offer::DESCRIPTOR,
    external_content_product_accept::DESCRIPTOR,
    external_content_product_push::DESCRIPTOR,
    external_content_export_qualification_testimony::DESCRIPTOR,
    external_content_accept_qualification_testimony::DESCRIPTOR,
    external_content_products::CAPTURE_DESCRIPTOR,
    external_content_products::PRODUCE_RUNTIME_SNAPSHOT_DESCRIPTOR,
    external_content_products::CONTINUE_RUNTIME_SNAPSHOT_CREATE_DESCRIPTOR,
    external_content_products::BOOTSTRAP_RUNTIME_SOURCE_DESCRIPTOR,
    external_content_products::GET_BOOTSTRAP_RUNTIME_SOURCE_DESCRIPTOR,
    external_content_products::OBSERVE_BOOTSTRAP_RUNTIME_SOURCE_DESCRIPTOR,
    external_content_products::TERMINATE_BOOTSTRAP_RUNTIME_SOURCE_DESCRIPTOR,
    external_content_products::GET_BOOTSTRAP_RUNTIME_SOURCE_TERMINATION_DESCRIPTOR,
    external_content_products::GET_RUNTIME_SNAPSHOT_DESCRIPTOR,
    external_content_products::OBSERVE_RUNTIME_SNAPSHOT_READINESS_DESCRIPTOR,
    external_content_products::CREATE_RUNTIME_SNAPSHOT_QUALIFICATION_DESCRIPTOR,
    external_content_products::VERIFY_RUNTIME_SNAPSHOT_QUALIFICATION_DESCRIPTOR,
    external_content_products::OBSERVE_RUNTIME_SNAPSHOT_QUALIFICATION_DESCRIPTOR,
    external_content_products::RUN_PRODUCT_QUALIFICATION_WORKER_DESCRIPTOR,
    external_content_products::TERMINATE_RUNTIME_SNAPSHOT_QUALIFICATION_DESCRIPTOR,
    external_content_products::GET_RUNTIME_SNAPSHOT_QUALIFICATION_DESCRIPTOR,
    external_content_products::GET_RUNTIME_SNAPSHOT_QUALIFICATION_TERMINATION_DESCRIPTOR,
    external_content_products::GET_DESCRIPTOR,
    external_content_products::COMPOSE_DESCRIPTOR,
    external_content_products::QUALIFY_DESCRIPTOR,
    external_content_products::QUALIFY_CONTENT_DESCRIPTOR,
    external_content_products::DERIVE_CONSUMER_QUALIFICATION_CONTEXT_DESCRIPTOR,
    product_qualification_launch::DESCRIPTOR,
    product_qualification_launch::CONTENT_DESCRIPTOR,
    external_content_activate::DESCRIPTOR,
    external_content_activation::DESCRIPTOR,
    external_content_bind::INSTALLED,
    external_content_bind::PROJECT_PRODUCT,
    external_content_bind::SELECTED,
    external_content_rebind::BINDINGS_DESCRIPTOR,
    external_content_rebind::REBIND_DESCRIPTOR,
    external_content_release::DESCRIPTOR,
    external_content_scrub::DESCRIPTOR,
    external_content_stranded::DESCRIPTOR,
    external_content_unregister::DESCRIPTOR,
    external_execution_candidate_program::DESCRIPTOR,
    external_execution_product_program::DESCRIPTOR,
    external_execution_channel::DESCRIPTOR,
    external_execution_channel::EXCHANGE_DESCRIPTOR,
    trace_branch::DESCRIPTOR,
    trace_inspect::DESCRIPTOR,
    commands_submit::DESCRIPTOR,
    commands_get::DESCRIPTOR,
    commands_wait::DESCRIPTOR,
    credential_profiles::CREATE_DESCRIPTOR,
    credential_profiles::GET_DESCRIPTOR,
    credential_profiles::LIST_DESCRIPTOR,
    credential_profiles::CONFIRM_DESCRIPTOR,
    credential_profiles::ABANDON_LOGIN_DESCRIPTOR,
    credential_profiles::REVOKE_DESCRIPTOR,
    credential_profiles::DELETE_DESCRIPTOR,
    dedicated_sessions::STATUS_DESCRIPTOR,
    dedicated_sessions::CANDIDATE_RESULT_DESCRIPTOR,
    dedicated_sessions::CHECKPOINT_DESCRIPTOR,
    dedicated_sessions::RESUME_DESCRIPTOR,
    dedicated_sessions::HANDOFF_PREFLIGHT_DESCRIPTOR,
    dedicated_sessions::HANDOFF_DESCRIPTOR,
    dedicated_sessions::COMMAND_DESCRIPTOR,
    dedicated_sessions::COMMAND_OBSERVATION_DESCRIPTOR,
    dedicated_sessions::APPROVALS_DESCRIPTOR,
    dedicated_sessions::RESOLVE_APPROVAL_DESCRIPTOR,
    dedicated_sessions::TERMINATE_DESCRIPTOR,
    dedicated_sessions::VALIDATE_CANDIDATE_DESCRIPTOR,
    dedicated_sessions::START_CANDIDATE_EVALUATION_DESCRIPTOR,
    dedicated_sessions::START_CANDIDATE_INTEGRATION_DESCRIPTOR,
    dedicated_sessions::QUALIFY_CANDIDATE_DESCRIPTOR,
    dedicated_sessions::PUBLISH_DESCRIPTOR,
    dedicated_sessions::DISCARD_DESCRIPTOR,
    worker_placements::PREFLIGHT_DESCRIPTOR,
    worker_placements::PREPARE_DESCRIPTOR,
    worker_placements::ADOPT_DESCRIPTOR,
    worker_placements::ABORT_DESCRIPTOR,
    bundle_install::DESCRIPTOR,
    bundle_pull::DESCRIPTOR,
    bundle_pull::registry_index::DESCRIPTOR,
    bundle_export::DESCRIPTOR,
    bundle_list::DESCRIPTOR,
    bundle_stage_clear::DESCRIPTOR,
    bundle_stage_plan::DESCRIPTOR,
    trust_list::LIST_DESCRIPTOR,
    records::GET_DESCRIPTOR,
    records::LIST_DESCRIPTOR,
    records::KINDS_DESCRIPTOR,
    revisions::LIST_DESCRIPTOR,
    revisions::GET_DESCRIPTOR,
    trust_list::SHOW_DESCRIPTOR,
    node_journal::DESCRIPTOR,
    bundle_remove::DESCRIPTOR,
    bundle_catalog_publish::DESCRIPTOR,
    bundle_catalog::UPLOAD,
    bundle_catalog::STAGE_LOCAL,
    bundle_catalog::INSPECT,
    bundle_catalog::RESOLVE,
    bundle_catalog::EXPORT_RECOVERY,
    bundle_catalog::RESTORE_GENESIS,
    bundle_release::INPUT_INSPECT,
    bundle_release::AUTHORITY_CALIBRATE,
    bundle_release::AUTHORITY_MEASURE,
    bundle_release::CORE_SEED_BUILD,
    bundle_release::CORE_SEED_INSPECT,
    bundle_release::CORE_SEED_CAPTURE,
    bundle_release::CORE_SEED_QUALIFY,
    bundle_release::GENERATION_BUILD,
    bundle_release::REQUEST_TREE_SIGNING,
    bundle_release::GENERATION_CAPTURE,
    bundle_release::GENERATION_QUALIFY,
    bundle_release::GENERATION_FINALIZE,
    bundle_release::SUBSTRATE_BUILD,
    bundle_release::SUBSTRATE_QUALIFY,
    bundle_release::SUBSTRATE_RELEASE_FINALIZE,
    bundle_release::SUBSTRATE_RELEASE_AUTHORIZATION,
    bundle_release::REQUEST_AUTHORIZATION,
    bundle_release::SET_COMPOSE,
    bundle_release::GENESIS_SET_COMPOSE,
    bundle_release::CATALOG_REQUEST_PUBLICATION,
    bundle_release::CATALOG_REMOTE_PUBLISH,
    bundle_release::SUBMIT,
    bundle_release::BOOTSTRAP,
    bundle_release::STATUS,
    bundle_smoke::DESCRIPTOR,
    bundle_verify::DESCRIPTOR,
    external_execution_provider_inventory::DESCRIPTOR,
    external_execution_settle_unknown_allocation::DESCRIPTOR,
    external_execution_status::DESCRIPTOR,
    graph_replay_report::DESCRIPTOR,
    maintenance_gc::DESCRIPTOR,
    rebuild::VERIFY_DESCRIPTOR,
    rebuild::REBUILD_DESCRIPTOR,
    authorize_key::DESCRIPTOR,
    authority_log_read::DESCRIPTOR,
    grants_list::DESCRIPTOR,
    end_grant::DESCRIPTOR,
    own_bundle_install::DESCRIPTOR,
    own_bundle_remove::DESCRIPTOR,
    renew_key::DESCRIPTOR,
    revoke_key::DESCRIPTOR,
    self_enrol::DESCRIPTOR,
    self_enrol::RENEW_DESCRIPTOR,
    endorsements::RECORD,
    endorsements::REVOKE,
    endorsements::LIST,
    publication::FREEZE,
    publication::PUBLISH,
    publication::RETIRE,
    publication::LIST,
    items_revised::DESCRIPTOR,
    remote_delegation::DELEGATE,
    remote_delegation::LIST,
    remote_delegation::REVOKE,
    remote_delegation::TOMBSTONE,
    authorize_client::DESCRIPTOR,
    offline_operations::SUBMIT,
    offline_operations::FACTS,
    offline_operations::STATUS,
    remote_offline_operations::SUBMIT,
    remote_offline_operations::FACTS,
    remote_offline_operations::STATUS,
    #[cfg(feature = "scheduling")]
    scheduler_register::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_deregister::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_explain::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_explain_fire::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_list::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_show_fires::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_next_fires::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_pause::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_run_now::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_resume::DESCRIPTOR,
    #[cfg(feature = "scheduling")]
    scheduler_reauthorize::DESCRIPTOR,
    sync_jobs_list::DESCRIPTOR,
    sync_jobs_inspect::DESCRIPTOR,
    remote_configure::DESCRIPTOR,
    remote_pin::DESCRIPTOR,
    remote_descriptor::DESCRIPTOR,
    remote_bind_project::DESCRIPTOR,
    remote_doctor::DESCRIPTOR,
    remote_list::DESCRIPTOR,
    remote_status::DESCRIPTOR,
    remote_worker_workflows::START_DESCRIPTOR,
    remote_worker_workflows::RESUME_DESCRIPTOR,
    remote_worker_workflows::QUERY_DESCRIPTOR,
    remote_push::DESCRIPTOR,
    remote_reconcile_project_head::DESCRIPTOR,
    remote_sync_project_ai::DESCRIPTOR,
    remote_project_status::DESCRIPTOR,
    remote_pull::DESCRIPTOR,
    remote_pull_worker_result::DESCRIPTOR,
    remote_execute::DESCRIPTOR,
    remote_import_admitted_head::DESCRIPTOR,
    remote_import_admitted_root::DESCRIPTOR,
    remote_sync_admitted_heads::DESCRIPTOR,
    remote_run::DESCRIPTOR,
    remote_admit::DESCRIPTOR,
    remote_admit_principal::DESCRIPTOR,
    remote_authorize::DESCRIPTOR,
    remote_revoke::DESCRIPTOR,
    remote_threads::DESCRIPTOR,
    remote_thread_status::DESCRIPTOR,
    remote_bundle_install::DESCRIPTOR,
    remote_vault_set::DESCRIPTOR,
    remote_vault_list::DESCRIPTOR,
    remote_vault_delete::DESCRIPTOR,
    vault_set::DESCRIPTOR,
    vault_list::DESCRIPTOR,
    vault_delete::DESCRIPTOR,
    tool_env_check::DESCRIPTOR,
    items_effective::DESCRIPTOR,
];
