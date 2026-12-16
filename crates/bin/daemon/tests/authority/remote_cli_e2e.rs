//! End to end through the real `ryeos` binary against two live daemons: an
//! operator pins a peer and reads its status with `ryeos remote configure` and
//! `ryeos remote status`.
//!
//! The origin node's remote is pinned by the verb itself, not by a config the
//! fixture wrote: the peer's public-key document is read over HTTP by the
//! origin daemon, and the fingerprint the operator expects must match it.

use ryeosd::test_support as common;

use std::process::Output;

use anyhow::{Context, Result, ensure};
use common::DaemonHarness;
use serde_json::Value;

use super::remote_delegation_e2e::{fingerprint, hosted_node_key, start_pair_with};

/// A remote name the pair's fixture does not write.
const CLI_REMOTE: &str = "by-cli";

fn ryeos(origin: &DaemonHarness, args: &[&str]) -> Output {
    std::process::Command::new(common::ryeos_binary())
        .args(args)
        .arg("--json")
        .env("RYEOS_APP_ROOT", &origin.state_path)
        .env("RYEOSD_BIN", common::ryeosd_binary())
        .env("HOME", origin.user_space.path())
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeos")
}

fn printed(output: &Output) -> String {
    format!(
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json_of(output: &Output, what: &str) -> Result<Value> {
    ensure!(
        output.status.success(),
        "{what} failed: {}",
        printed(output)
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("{what} printed no JSON: {}", printed(output)))
}

/// `ryeos remote configure` pins a live peer by the fingerprint the operator
/// expects, and `ryeos remote status` then reports the pinned vault matching the
/// peer's own.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_pins_a_live_peer_and_reads_its_status() -> Result<()> {
    let pair = start_pair_with(None, &[]).await?;
    let url = format!("http://{}", pair.hosted.bind);
    let expected = fingerprint(&hosted_node_key());

    let configured = json_of(
        &ryeos(
            &pair.origin,
            &[
                "remote",
                "configure",
                CLI_REMOTE,
                "--url",
                &url,
                "--expect-fingerprint",
                &expected,
            ],
        ),
        "remote configure",
    )?;
    let vault = configured
        .pointer("/result/vault_fingerprint")
        .or_else(|| configured.get("vault_fingerprint"))
        .and_then(Value::as_str)
        .with_context(|| format!("configure returned no vault fingerprint: {configured}"))?;
    ensure!(!vault.is_empty(), "empty vault fingerprint: {configured}");

    let status = json_of(
        &ryeos(&pair.origin, &["remote", "status", CLI_REMOTE]),
        "remote status",
    )?;
    let matches = status
        .pointer("/result/remote/configured_vault_matches")
        .or_else(|| status.pointer("/remote/configured_vault_matches"));
    ensure!(
        matches == Some(&Value::Bool(true)),
        "the live peer's vault fingerprint is not the pinned one: {status}"
    );
    Ok(())
}
