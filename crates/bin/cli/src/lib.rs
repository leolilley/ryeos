// ryeos-cli — CLI for Rye OS
//
// Public surface for integration tests.

pub mod arg_bind;
mod authority_log_check;
mod authority_log_examine;
mod bundle_set_update;
mod client_handlers;
pub mod client_key;
mod codex_device_login;
mod command_settings;
pub mod daemon_preflight;
pub mod dispatcher;
mod doctor_active_bundle_set;
mod doctor_external_bindings;
mod doctor_external_status;
mod doctor_graph_replay;
mod doctor_hook_layer;
mod doctor_host_id_map_tools;
mod doctor_host_service_path;
mod doctor_idle_outbound;
mod doctor_public_routes;
mod doctor_record_keys;
mod doctor_recording_depths;
mod doctor_restart_skipped;
mod doctor_revoked_dependents;
#[cfg(feature = "model-provider-setup")]
mod doctor_spend_route;
pub mod effective_metadata;
pub mod error;
pub mod exec_stream;
pub mod exit;
pub mod help;
mod help_screens;
pub mod help_source;
mod lifecycle_binaries_record;
mod lifecycle_binaries_verify;
mod lifecycle_bundle_resign;
mod lifecycle_bundle_seal;
mod lifecycle_bundle_staging;
mod lifecycle_bundle_state;
pub mod lifecycle_commands;
mod lifecycle_credential_backup;
mod lifecycle_external_compose;
mod lifecycle_external_credential;
mod lifecycle_external_qualification_compose;
mod lifecycle_external_recompose;
mod lifecycle_external_retire;
mod lifecycle_external_snapshot_compose;
mod lifecycle_host_access;
mod lifecycle_key_rotation;
mod lifecycle_offline_operation;
mod lifecycle_project;
mod lifecycle_registry;
mod lifecycle_release_records;
mod lifecycle_trust;
pub mod node_descriptors;
mod node_rename_command;
mod node_sign_edit;
mod node_upgrade;
mod node_upgrade_first_holder;
mod node_upgrade_grants;
pub mod offline_apply;
pub mod offline_dispatch;
pub mod package_dispatch;
pub mod presenter;
mod product_publish;
pub mod project_resolve;
pub mod release_manifest;
mod runtime_snapshot_run;
#[cfg(feature = "model-provider-setup")]
pub(crate) mod setup;
#[cfg(test)]
pub(crate) mod test_env;
pub(crate) mod thread_diagnostics;
mod timeline_text;
pub mod transport;
pub mod tty;
