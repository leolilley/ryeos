//! The client contract's conformance cases, run through the TypeScript client
//! in the `clients` bundle. Each test starts a real daemon and runs one case of
//! `bundles/clients/tests/conformance.ts`, named as the contract page names it.
//! The setup and the exit-status check are the Python module's, shared.
//!
//! The driver needs Node 22.18.0 or later. `RYEOS_CLIENTS_NODE` names a Node;
//! unset, `node` is used. An older Node fails the test: a skipped case would
//! prove nothing.

use super::client_contract_python_e2e::{Driver, run_driver_case};

const TYPESCRIPT: Driver = Driver {
    program_env: "RYEOS_CLIENTS_NODE",
    default_program: "node",
    flags: &[],
    script: "bundles/clients/tests/conformance.ts",
};

#[tokio::test(flavor = "multi_thread")]
async fn errors_error_code_shape() {
    run_driver_case(&TYPESCRIPT, "errors_error_code_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_code_shape() {
    run_driver_case(&TYPESCRIPT, "errors_code_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_status_only_shape() {
    run_driver_case(&TYPESCRIPT, "errors_status_only_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn u64_value_above_2_pow_53_round_trips_by_digits() {
    run_driver_case(
        &TYPESCRIPT,
        "u64_value_above_2_pow_53_round_trips_by_digits",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_launch_status_names_the_accepted_launch() {
    run_driver_case(
        &TYPESCRIPT,
        "lost_ack_launch_status_names_the_accepted_launch",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_thread_record_readable_after_a_lost_final_read() {
    run_driver_case(
        &TYPESCRIPT,
        "lost_ack_thread_record_readable_after_a_lost_final_read",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_launch_is_cancelled_and_second_cancel_is_answered() {
    run_driver_case(
        &TYPESCRIPT,
        "cancel_launch_is_cancelled_and_second_cancel_is_answered",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_resume_after_last_event_id() {
    run_driver_case(&TYPESCRIPT, "reconnect_resume_after_last_event_id").await;
}
