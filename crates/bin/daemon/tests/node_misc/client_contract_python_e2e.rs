//! The client contract's conformance cases, run through the Python client in
//! the `clients` bundle. Each test starts a real daemon and runs one case of
//! `bundles/clients/tests/conformance.py`, named as the contract page names it.
//! The TypeScript module reuses `run_driver_case` with its own driver.
//! The driver judges the case from the wire fields its client returns; this
//! module only starts it and checks that it exited successfully.
//!
//! The driver needs the `cryptography` package. `RYEOS_CLIENTS_PYTHON` names a
//! Python that has it; unset, `python3` is used. A missing package fails the
//! test: a skipped case would prove nothing.

use ryeosd::test_support as common;

use std::io::Write;
use std::process::{Command, Stdio};

use super::client_contract_e2e::{ECHO_TOOL, limited_key};
use super::client_contract_launch_e2e::{QUICK_TOOL, SLOW_TOOL};
use common::DaemonHarness;
use common::fast_fixture::write_authorized_key_with_scopes;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use serde_json::json;

/// The 32-byte seed of `key` as hex, read from its PKCS#8 form (the octet
/// string `04 20` ends the 16-byte header and the seed follows), for the
/// client driver's config.
fn seed_hex(key: &lillux::crypto::Ed25519SigningKey) -> String {
    let der = key.to_pkcs8_der().expect("encode key");
    assert_eq!(&der[14..16], &[0x04, 0x20], "PKCS#8 Ed25519 seed header");
    hex(&der[16..48])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Which driver runs a case: the environment variable that names its program,
/// the program used when that is unset, its flags, and its script under the
/// workspace root.
pub(crate) struct Driver {
    pub(crate) program_env: &'static str,
    pub(crate) default_program: &'static str,
    pub(crate) flags: &'static [&'static str],
    pub(crate) script: &'static str,
}

const PYTHON: Driver = Driver {
    program_env: "RYEOS_CLIENTS_PYTHON",
    default_program: "python3",
    flags: &["-B"],
    script: "bundles/clients/tests/conformance.py",
};

async fn run_case(case: &str) {
    run_driver_case(&PYTHON, case).await;
}

/// Start a daemon with a key limited to the status read, write the tools the
/// cases launch, and run the named case through the driver's client.
pub(crate) async fn run_driver_case(driver: &Driver, case: &str) {
    let limited = limited_key();
    let (h, fixture) = DaemonHarness::start_fast_with(
        {
            let limited = limited.clone();
            move |state_path, _user, fixture| {
                write_authorized_key_with_scopes(
                    state_path,
                    &limited,
                    &fixture.node,
                    &["ryeos.execute.service.node/status"],
                )
            }
        },
        |_| {},
    )
    .await
    .expect("start a daemon with a limited key");
    let operator = h.user_key.clone().expect("fast fixture operator key");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let project = tempfile::tempdir().expect("project tempdir");
    for (category, name, body) in [
        ("clientlaunch", "quick.yaml", QUICK_TOOL),
        ("clientlaunch", "slow.yaml", SLOW_TOOL),
        ("clientcontract", "echo.py", ECHO_TOOL),
    ] {
        let dir = project.path().join(".ryeos/tools").join(category);
        std::fs::create_dir_all(&dir).expect("create tools dir");
        std::fs::write(
            dir.join(name),
            lillux::signature::sign_content(body, &fixture.user, "#", None),
        )
        .expect("write tool");
    }
    let config = json!({
        "base_url": format!("http://{}", h.bind),
        "audience": format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&node_key.public_key())
        ),
        "operator_seed": seed_hex(&operator),
        "limited_seed": seed_hex(&limited),
        "project_path": project.path(),
        "quick_ref": "tool:clientlaunch/quick",
        "slow_ref": "tool:clientlaunch/slow",
        "echo_ref": "tool:clientcontract/echo",
        "policy_projectless_wait": ExecutionPolicy::projectless(ExecutionResponse::Wait),
        "policy_live_wait": ExecutionPolicy::local_live(ExecutionResponse::Wait),
        "policy_accepted": ExecutionPolicy::local_live(ExecutionResponse::Accepted),
    })
    .to_string();

    let program =
        std::env::var(driver.program_env).unwrap_or_else(|_| driver.default_program.into());
    let flags = driver.flags;
    let script = common::workspace_root().join(driver.script);
    let case = case.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(program)
            .args(flags)
            .arg(script)
            .arg(&case)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the driver");
        child
            .stdin
            .take()
            .expect("driver stdin")
            .write_all(config.as_bytes())
            .expect("send the driver its configuration");
        child.wait_with_output().expect("wait for the driver")
    })
    .await
    .expect("join the driver");
    assert!(
        output.status.success(),
        "the driver failed ({}):\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_error_code_shape() {
    run_case("errors_error_code_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_code_shape() {
    run_case("errors_code_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_status_only_shape() {
    run_case("errors_status_only_shape").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn u64_value_above_2_pow_53_round_trips_by_digits() {
    run_case("u64_value_above_2_pow_53_round_trips_by_digits").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_launch_status_names_the_accepted_launch() {
    run_case("lost_ack_launch_status_names_the_accepted_launch").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_ack_thread_record_readable_after_a_lost_final_read() {
    run_case("lost_ack_thread_record_readable_after_a_lost_final_read").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_launch_is_cancelled_and_second_cancel_is_answered() {
    run_case("cancel_launch_is_cancelled_and_second_cancel_is_answered").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_resume_after_last_event_id() {
    run_case("reconnect_resume_after_last_event_id").await;
}
