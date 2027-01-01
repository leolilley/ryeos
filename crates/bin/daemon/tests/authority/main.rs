//! ryeosd integration tests: operator and principal authority, tagged authority in the coverage map.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

mod acting_principal_e2e;
mod admission_claim_e2e;
mod controller_grant_inventory_e2e;
mod credential_backup_cli_e2e;
mod endorsement_e2e;
mod fresh_act_cases_e2e;
mod fresh_act_execute_e2e;
mod grant_lifecycle_e2e;
mod grants_list_e2e;
mod handler_route_authority_e2e;
mod items_list_read_e2e;
mod no_key_roles_e2e;
mod node_locality_e2e;
mod offline_operation_delivery_e2e;
mod operator_rotation_owner_e2e;
mod operator_service_graph_caller_e2e;
mod pinned_snapshot_reach_e2e;
mod product_transport_large_content_e2e;
mod qualification_testimony_transport_e2e;
mod remote_cli_e2e;
mod remote_delegation_e2e;
mod remote_offline_operation_delivery_e2e;
#[allow(
    dead_code,
    reason = "shared by test binaries; not every binary uses every helper"
)]
#[path = "../common/remote_pair.rs"]
mod remote_pair;
mod remote_principal_operator_key_e2e;
mod remote_worker_child_result_e2e;
mod remote_worker_run_refusals_e2e;
mod remote_worker_stub;
mod retired_publisher_e2e;
mod revoked_bundle_signer_e2e;
mod root_admission_e2e;
mod route_principal_authority_e2e;
mod self_enrolment_e2e;
mod self_enrolment_node_e2e;
mod threads_list_read_e2e;
mod trust_registry_e2e;
mod two_identities_e2e;
