//! The node's maintenance, capacity and offline-operation verbs as handlers
//! of the installed package's command items.
//!
//! Each handler reads no settings: its item carries none, and one that does
//! is refused. It then runs the verb on the CLI's own runtime with the
//! command's own arguments.

use super::item_handler::item_handler;
use super::*;

item_handler!(run_node_reset_execution_history_item, sync run_execution_history_reset_command);
item_handler!(run_node_reset_execution_history_scratch_item, sync run_execution_history_scratch_command);
item_handler!(run_node_reset_authorization_item, sync run_node_auth_reset_command);
item_handler!(run_node_authorization_revoke_item, sync run_node_auth_revoke_command);
item_handler!(run_node_authorization_export_revocations_item, sync crate::lifecycle_credential_backup::run_export_revocations);
item_handler!(run_node_reset_accounting_ledger_item, sync run_node_accounting_ledger_reset_command);
item_handler!(run_node_reset_replay_indexes_item, sync run_node_replay_reset_command);
item_handler!(run_node_reset_external_content_bindings_item, sync run_node_external_content_reset_command);
item_handler!(run_node_reset_bundle_events_item, sync run_node_bundle_event_reset_command);
item_handler!(run_node_large_objects_purge_quarantine_item, sync run_node_large_object_quarantine_purge_command);
item_handler!(run_node_reset_policy_generation_item, sync run_node_policy_generation_reset_command);
item_handler!(run_node_capacity_reissue_item, sync run_node_capacity_reissue_command);
item_handler!(run_node_capacity_repair_account_item, sync run_node_capacity_repair_account_command);
item_handler!(run_node_capacity_reanchor_item, sync run_node_capacity_reanchor_command);
item_handler!(run_node_offline_operation_facts_item, async run_node_offline_operation_facts_command);
item_handler!(run_node_offline_operation_sign_item, sync crate::lifecycle_offline_operation::run_sign);
item_handler!(run_node_offline_operation_submit_item, async crate::lifecycle_offline_operation::run_submit);
item_handler!(run_node_offline_operation_list_item, async crate::lifecycle_offline_operation::run_list);
item_handler!(run_node_allow_restart_item, sync run_node_allow_restart_command);
item_handler!(run_node_substrate_digest_item, sync run_node_substrate_digest_command);
item_handler!(run_node_authority_log_check_item, async crate::authority_log_check::run);
item_handler!(run_node_authority_log_examine_item, sync crate::authority_log_examine::run);
item_handler!(run_node_sign_edit_item, sync crate::node_sign_edit::run);
item_handler!(run_node_rename_item, sync crate::node_rename_command::run);
