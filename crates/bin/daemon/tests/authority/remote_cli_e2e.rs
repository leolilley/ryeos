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

use super::remote_delegation_e2e::{
    HOSTED_REMOTE, STAGED_BUNDLE, fingerprint, hosted_node_key, start_pair_admitting,
    start_pair_with,
};

/// A remote name the pair's fixture does not write.
const CLI_REMOTE: &str = "by-cli";

/// What a bundle fetch needs on the peer: the export, then the object reads.
const FETCH_SCOPES: &[&str] = &[
    "ryeos.execute.service.bundle/export",
    "ryeos.execute.service.objects/get",
];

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
        .get("vault_fingerprint")
        .and_then(Value::as_str)
        .with_context(|| format!("configure returned no vault fingerprint: {configured}"))?;
    ensure!(!vault.is_empty(), "empty vault fingerprint: {configured}");

    let status = json_of(
        &ryeos(&pair.origin, &["remote", "status", CLI_REMOTE]),
        "remote status",
    )?;
    ensure!(
        status.pointer("/remote/configured_vault_matches") == Some(&Value::Bool(true)),
        "the live peer's vault fingerprint is not the pinned one: {status}"
    );
    Ok(())
}

/// A wrong expected fingerprint is refused by the real verb and pins nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_refuses_a_peer_whose_fingerprint_is_not_the_expected_one() -> Result<()> {
    let pair = start_pair_with(None, &[]).await?;
    let url = format!("http://{}", pair.hosted.bind);
    let wrong = fingerprint(&common::fast_fixture::user_signing_key());
    let refused = ryeos(
        &pair.origin,
        &[
            "remote",
            "configure",
            "by-cli-wrong",
            "--url",
            &url,
            "--expect-fingerprint",
            &wrong,
        ],
    );
    ensure!(
        !refused.status.success(),
        "a wrong expected fingerprint was accepted: {}",
        printed(&refused)
    );
    let status = ryeos(&pair.origin, &["remote", "status", "by-cli-wrong"]);
    ensure!(
        !status.status.success(),
        "a refused configure left a pin behind: {}",
        printed(&status)
    );
    Ok(())
}

/// Sign a delegation for HOSTED, then fetch a bundle from it, through the real
/// verbs. `admit_origin` says whether HOSTED has admitted this node.
async fn delegate_then_install(admit_origin: bool) -> Result<Output> {
    let pair = start_pair_admitting(None, FETCH_SCOPES, admit_origin).await?;
    json_of(
        &ryeos(
            &pair.origin,
            &[
                "remote",
                "delegate",
                "--remote",
                HOSTED_REMOTE,
                "--scopes",
                &FETCH_SCOPES.join(","),
            ],
        ),
        "remote delegate",
    )?;
    Ok(ryeos(
        &pair.origin,
        &["remote", "bundle-install", HOSTED_REMOTE, STAGED_BUNDLE],
    ))
}

/// A peer that never admitted this node refuses the verb that needs the
/// relation (a bundle fetch). The delegation is signed locally first, so the
/// install does go out to the peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_never_admitted_this_node_refuses_a_bundle_install() -> Result<()> {
    let refused = delegate_then_install(false).await?;
    ensure!(
        !refused.status.success(),
        "a peer that never admitted this node accepted a bundle install: {}",
        printed(&refused)
    );
    // The peer's 401 reaches the CLI as the origin's typed `remote_http_error`, not its 500 `internal`.
    // The CLI prints the daemon's body as the text of its own `cli_daemon_request_failed` message, so
    // the typed body is read back out of that message (the peer's refusal here is `{"error":..}`
    // with no typed code of its own, so `remote.code` is absent; X-6d's crate tests cover a typed body).
    let stdout = String::from_utf8_lossy(&refused.stdout);
    let value: Value = serde_json::from_str(stdout.trim_end())
        .with_context(|| format!("the refusal printed no JSON error: {}", printed(&refused)))?;
    let message = value["error"]["message"].as_str().unwrap_or_default();
    let body: Value = message
        .strip_prefix("daemon returned HTTP 401: ")
        .and_then(|text| serde_json::from_str(text).ok())
        .with_context(|| {
            format!(
                "the origin did not answer 401 with a typed body: {}",
                printed(&refused)
            )
        })?;
    ensure!(
        body["code"] == "remote_http_error" && body["remote"]["status"] == 401,
        "the refusal was not typed with the peer's status: {}",
        printed(&refused)
    );
    ensure!(
        body["remote"]["url"]
            .as_str()
            .is_some_and(|url| url.ends_with("/bundle/export")),
        "the refusal does not name the peer's route: {}",
        printed(&refused)
    );
    ensure!(
        body["retryable"] == false && body["remote"].get("code").is_none(),
        "a peer's untyped 401 must be a non-retryable refusal with no invented code: {}",
        printed(&refused)
    );
    Ok(())
}

/// The control: the same two verbs against a peer that has admitted this node
/// succeed, so the refusal above comes from the missing relation.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_steps_succeed_once_the_peer_admits_this_node() -> Result<()> {
    let installed = delegate_then_install(true).await?;
    ensure!(
        installed.status.success(),
        "an admitted peer refused the bundle install: {}",
        printed(&installed)
    );
    Ok(())
}
