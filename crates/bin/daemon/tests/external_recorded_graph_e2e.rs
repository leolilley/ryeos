#![recursion_limit = "512"]
#![allow(dead_code, unused_imports)]
//! A recorded ordinary external Tool, run through the daemon under enforced
//! isolation with a guest runtime the daemon qualified itself: the graph's
//! action executes once, replays from its effect record after a real daemon
//! restart, and the varied graph misses on every new marker. The replay report
//! and doctor read the same runs.

use ryeosd::test_support as common;

mod host_backed_qualification;
#[path = "external_recorded_graph/managed_replay.rs"]
mod managed_replay;

#[path = "../../../../tests/e2e/external-execution/support/candidate_authoring.rs"]
mod candidate_authoring;
#[path = "../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;
#[cfg(all(unix, feature = "handoff-test-support"))]
#[path = "../../../../tests/e2e/external-execution/support/guest_runtime_flow.rs"]
mod guest_runtime_flow;
#[path = "../../../../tests/e2e/external-execution/support/guest_runtime_producer.rs"]
mod guest_runtime_producer;
#[path = "../../../../tests/e2e/external-execution/support/ordinary_direct.rs"]
mod ordinary_direct;
#[path = "../../../../tests/e2e/external-execution/support/ordinary_evidence.rs"]
mod ordinary_evidence;
#[path = "../../../../tests/e2e/external-execution/support/ordinary_fixture.rs"]
mod ordinary_fixture;
#[path = "../../../../tests/e2e/external-execution/support/public_qualification.rs"]
mod public_qualification;
#[path = "../../../../tests/e2e/external-execution/support/qualification_fixture_node.rs"]
mod qualification_fixture_node;
#[path = "../../../../tests/e2e/external-execution/support/qualification_node.rs"]
mod qualification_node;
#[path = "../../../../tests/e2e/external-execution/support/retained_runtime_producer.rs"]
mod retained_runtime_producer;
#[path = "../../../../tests/e2e/external-execution/support/runtime_qualification.rs"]
mod runtime_qualification;
#[path = "../../../../tests/e2e/external-execution/support/signed_bundle.rs"]
mod signed_bundle;

#[path = "external_recorded_graph/failure_report.rs"]
mod failure_report;
use ordinary_fixture::*;
use public_qualification::production_service;

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_state::external_content::products::ProductCaptureEvidence;
use serde_json::{Value, json};

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn recorded_external_tool_replays_after_real_daemon_restart() -> anyhow::Result<()> {
    use ryeos_runtime::callback_contract::{
        RuntimeDispatchEffectClass, RuntimeDispatchPublication, RuntimeDispatchSource,
    };
    // SAFETY: set before any thread of this test runs; this test is run alone.
    unsafe {
        std::env::set_var(
            "RUST_LOG",
            "info,ryeosd=debug,ryeos_executor=debug,ryeos_graph_runtime=debug,ryeos_app::external_placement=debug,ryeos_app::thread_lifecycle=debug,ryeos_app::external_content_admission=debug",
        );
    }
    let mut fixture = prepare_public_ordinary_fixture(true).await?;
    let (first, executed, first_chain, first_root) =
        match ordinary_recorded_pass(&fixture, "L-f87889391aeb628e19d2cf0ab3444501").await {
            Ok(pass) => pass,
            Err(error) => {
                let failure = format!("{error:#}");
                let report = failure_report::failure_report(&fixture.harness, &failure).await;
                anyhow::bail!("{failure}{report}");
            }
        };
    assert_eq!(executed.source, RuntimeDispatchSource::Executed);
    assert_eq!(executed.effect_class, RuntimeDispatchEffectClass::Recorded);
    assert_eq!(executed.publication, RuntimeDispatchPublication::Inserted);
    assert!(executed.effect_identity.is_some() && executed.record_hash.is_some());
    assert_eq!(executed.replayed_from, None);
    let provider = fixture.provider.path().join("provider");
    let contacts = ordinary_lifecycle_contacts(&provider)?;
    let first_result = first
        .pointer("/result/result/result")
        .context("recorded graph return")?;
    assert!(
        first_result
            .to_string()
            .contains("selected-runtime-program-v1")
    );
    assert!(
        !fixture.relay.0.is_finished(),
        "channel relay stopped before restart"
    );

    // Only after authoritative completion and independently proved guest
    // death. Restart this disposable daemon, preserving its exact state,
    // endpoint, source, product binding and action. No installed node changes.
    // The launch links are read while it is stopped.
    fixture.harness.kill_daemon().await?;
    let children = ordinary_linked_children(&fixture.harness.state_path, &first_root);
    fixture.harness.respawn_with(|_| {}).await?;
    assert_eq!(
        ordinary_lifecycle_contacts(&provider)?,
        contacts,
        "restart contacted provider lifecycle"
    );
    assert!(
        !fixture.relay.0.is_finished(),
        "channel relay stopped during restart"
    );
    verify_ordinary_chain(&first_chain, &first_root, &children)?;
    assert_eq!(
        children.len(),
        1,
        "first action must launch exactly one external Tool"
    );
    let child = production_service(
        &fixture.harness,
        "service:threads/get",
        json!({"thread_id":children[0]}),
    )
    .await?;
    eprintln!("recorded external authoritative child: {child}");
    assert_eq!(child["thread"]["status"], "completed");
    assert_eq!(child["thread"]["item_ref"], ordinary_direct::TOOL_REF);
    ordinary_evidence::verify(
        &fixture.harness.state_path,
        &child["thread"],
        &child["result"]["result"],
        &child["artifacts"],
        &fixture.snapshot_hash,
    )?;
    let (second, replayed, second_chain, second_root) =
        ordinary_recorded_pass(&fixture, "L-f87889391aeb628e19d2cf0ab3444502").await?;
    if replayed.source != RuntimeDispatchSource::EffectRecord {
        anyhow::bail!(
            "the launch after the restart did not replay (source {:?}; identity {:?} / {:?})\n{}",
            replayed.source,
            executed.effect_identity,
            replayed.effect_identity,
            failure_report::effect_identity_diff(&fixture.harness, &first_chain, &second_chain)
                .await,
        );
    }
    assert_eq!(replayed.effect_class, RuntimeDispatchEffectClass::Recorded);
    assert_eq!(
        replayed.publication,
        RuntimeDispatchPublication::NotApplicable
    );
    assert_eq!(replayed.action_digest, executed.action_digest);
    assert_eq!(replayed.effect_identity, executed.effect_identity);
    assert_eq!(replayed.record_hash, executed.record_hash);
    assert_eq!(replayed.replayed_from, executed.record_hash);
    assert_eq!(second.pointer("/result/result/result"), Some(first_result));
    // The launch answered by replay records its own lineage, not the first
    // run's. The Tool the first run dispatched carries its root as the run
    // that evaluated it; a root is launched by no run, so the replayed root's
    // own capsule carries what the first root's carries, and never the first
    // root's id.
    let first_tool =
        failure_report::dispatched_tool_origin_chain(&fixture.harness, &first_chain).await?;
    assert_eq!(
        first_tool.as_deref(),
        Some(first_root.as_str()),
        "the dispatched Tool names the run that evaluated it"
    );
    let second_own = failure_report::own_origin_chain(&fixture.harness, &second_root).await?;
    assert_eq!(
        second_own,
        failure_report::own_origin_chain(&fixture.harness, &first_root).await?,
        "the replayed launch's own lineage differs in kind from the first root's"
    );
    assert_ne!(
        second_own,
        Some(first_root.clone()),
        "the replayed launch carries the original run's origin chain"
    );

    fixture.harness.kill_daemon().await?;
    let replay_children = ordinary_linked_children(&fixture.harness.state_path, &second_root);
    verify_ordinary_chain(&second_chain, &second_root, &replay_children)?;
    assert!(replay_children.is_empty(), "effect replay launched a child");
    assert_eq!(
        ordinary_lifecycle_contacts(&provider)?,
        contacts,
        "effect replay contacted provider lifecycle"
    );

    // The checks above are over. The varied launches below execute and so
    // contact the provider; they come after the replay's own no-contact claim.
    fixture.harness.respawn_with(|_| {}).await?;
    // The replay report and `ryeos node doctor`'s graph_replay row, read on
    // this recorded graph. The graph above ran twice: a Miss, then a Replay.
    // Any replay among a node's newest observed runs clears it, so neither
    // names the node.
    let report =
        production_service(&fixture.harness, "service:graph/replay-report", json!({})).await?;
    assert_eq!(report["never_replayed_after_runs"], 3, "{report:#}");
    assert_eq!(
        report["nodes"],
        json!([]),
        "replayed node named: {report:#}"
    );
    let row = doctor_graph_replay_row(&fixture.harness);
    assert_eq!(row["status"], "ok", "{row:#}");
    assert_eq!(row["detail"]["nodes"], json!([]), "{row:#}");

    // A second recorded graph whose one action carries a different marker on
    // each run, so its effect identity is new every time: three Misses and no
    // Replay. The never-replayed finding comes from the varied marker, so a
    // later change to what the effect identity covers fails this test on
    // purpose. The report and doctor name its node `run` by id.
    for (launch, marker) in [
        ("L-f87889391aeb628e19d2cf0ab3444503", "first"),
        ("L-f87889391aeb628e19d2cf0ab3444504", "second"),
        ("L-f87889391aeb628e19d2cf0ab3444505", "third"),
    ] {
        let request = ordinary_direct::varied_request(
            fixture.project.path(),
            &fixture.snapshot_hash,
            ExecutionResponse::Accepted,
            marker,
        )?;
        let (_, miss, _, _) = ordinary_recorded_pass_of(&fixture, launch, request).await?;
        assert_eq!(miss.source, RuntimeDispatchSource::Executed, "{marker}");
        assert_eq!(
            miss.publication,
            RuntimeDispatchPublication::Inserted,
            "{marker}"
        );
    }
    let report =
        production_service(&fixture.harness, "service:graph/replay-report", json!({})).await?;
    let named = report["nodes"].as_array().context("report nodes")?;
    assert_eq!(
        named.len(),
        1,
        "exactly the varied graph's node: {report:#}"
    );
    assert_eq!(named[0]["node"], "run", "{report:#}");
    assert_eq!(named[0]["runs_observed"], 3, "{report:#}");
    assert_eq!(named[0]["misses"], 3, "{report:#}");
    assert!(
        named[0]["graph"]
            .as_str()
            .is_some_and(|graph| graph.contains("ordinary-direct/varied")),
        "the finding names the varied graph, not the replayed one: {report:#}"
    );
    let row = doctor_graph_replay_row(&fixture.harness);
    assert_eq!(row["status"], "warning", "{row:#}");
    let doctor_nodes = row["detail"]["nodes"].as_array().context("doctor nodes")?;
    assert_eq!(doctor_nodes.len(), 1, "{row:#}");
    assert_eq!(doctor_nodes[0]["node"], "run", "{row:#}");
    assert_eq!(doctor_nodes[0]["graph"], named[0]["graph"], "{row:#}");
    eprintln!(
        "recorded external replay summary: {}",
        json!({
            "first_root":first["thread"]["thread_id"],"second_root":second["thread"]["thread_id"],
            "snapshot":fixture.snapshot_hash,"executed":executed,"replayed":replayed,
            "lifecycle_contact_witness_sha256":lillux::sha256_hex(&contacts),
            "executed_count":1,"effect_record_count":1,"new_provider_lifecycle_calls":0,
            "inspection_subprocesses_outside_contact_claim":true,
        })
    );
    Ok(())
}

/// The external Tool launched on its own and detached reaches its start: the
/// detached launch takes its admission guard only after the start check ran,
/// as the recorded graph's waited child does.
#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn detached_external_tool_reaches_its_start_and_completes() -> anyhow::Result<()> {
    let fixture = prepare_public_ordinary_fixture(true).await?;
    let mut request = ordinary_direct::request(
        fixture.project.path(),
        &fixture.snapshot_hash,
        ExecutionResponse::Accepted,
    )?;
    request["launch_id"] = json!("L-f87889391aeb628e19d2cf0ab3444510");
    let (status, accepted) = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        fixture.harness.post_json("/execute/launch", request),
    )
    .await
    .context("detached external acceptance uncertain; retain launch ID, never relaunch")??;
    if status != reqwest::StatusCode::ACCEPTED {
        let failure = format!("detached external tool refused: {status}: {accepted}");
        let report = failure_report::failure_report(&fixture.harness, &failure).await;
        anyhow::bail!("{failure}{report}");
    }
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted detached external tool")?
        .to_owned();
    let detail = tokio::time::timeout(std::time::Duration::from_secs(180), async {
        loop {
            let response = production_service(
                &fixture.harness,
                "service:threads/get",
                json!({"thread_id":root}),
            )
            .await?;
            let status = response
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .context("detached external thread status")?;
            if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                .is_some_and(|status| status.is_terminal())
            {
                return Ok::<_, anyhow::Error>(response);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .context("detached external tool did not finish")??;
    anyhow::ensure!(
        detail.pointer("/thread/status") == Some(&json!("completed"))
            && detail.pointer("/result/outcome_code") == Some(&json!("exit:0"))
            && detail.pointer("/result/error") == Some(&Value::Null),
        "detached external tool did not complete: {detail}"
    );
    assert_eq!(detail["thread"]["item_ref"], ordinary_direct::TOOL_REF);
    Ok(())
}

/// The same external Tool launched the ordinary waited way, as the control
/// for the detached case: if this fails too, the cause is not the detached path.
#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn waited_external_tool_control_completes() -> anyhow::Result<()> {
    let fixture = prepare_public_ordinary_fixture(true).await?;
    let request = ordinary_direct::request(
        fixture.project.path(),
        &fixture.snapshot_hash,
        ExecutionResponse::Wait,
    )?;
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        fixture.harness.post_json("/execute", request),
    )
    .await
    .context("waited external tool uncertain; never relaunch")??;
    if !status.is_success() {
        let failure = format!("waited external tool refused: {status}: {response}");
        let report = failure_report::failure_report(&fixture.harness, &failure).await;
        anyhow::bail!("{failure}{report}");
    }
    assert_eq!(response["thread"]["status"], "completed");
    Ok(())
}

/// The same waited launch against a binding that selects no guest runtime
/// qualification is still refused, with the reason in the thread's
/// diagnostics: the rule the other cases' fixture satisfies.
#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_waited_external_tool_without_a_selected_qualification_is_refused() -> anyhow::Result<()>
{
    let fixture = prepare_public_ordinary_fixture(false).await?;
    let request = ordinary_direct::request(
        fixture.project.path(),
        &fixture.snapshot_hash,
        ExecutionResponse::Wait,
    )?;
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        fixture.harness.post_json("/execute", request),
    )
    .await
    .context("waited external tool uncertain; never relaunch")??;
    anyhow::ensure!(
        !status.is_success(),
        "a launch with no selected qualification was accepted: {response}"
    );
    let thread_id = response
        .pointer("/details/thread_id")
        .and_then(Value::as_str)
        .context("refused launch names its thread")?;
    let diagnostics = production_service(
        &fixture.harness,
        "service:threads/diagnostics",
        json!({"thread_id": thread_id}),
    )
    .await?;
    assert_eq!(
        diagnostics.pointer("/diagnostics/reason"),
        Some(&json!(
            "ordinary external execution requires a selected guest runtime qualification"
        ))
    );
    Ok(())
}

fn ordinary_observation_diagnostic(
    elapsed_ms: u128,
    daemon_before_drop: &str,
    error: &anyhow::Error,
) -> String {
    // Include every cause, subject to an explicit diagnostic bound; never
    // inspect request bodies, channel capabilities or provider credentials.
    let details = format!("daemon_before_drop={daemon_before_drop}; error_chain={error:#}");
    let mut chars = details.chars();
    let bounded: String = chars.by_ref().take(8192).collect();
    let suffix = if chars.next().is_some() {
        " [diagnostic truncated]"
    } else {
        ""
    };
    format!(
        "ordinary execution observation failed after {elapsed_ms}ms; {bounded}{suffix}; do not relaunch"
    )
}

#[test]
fn ordinary_observation_diagnostic_preserves_exit_elapsed_and_causes() {
    let error = anyhow::anyhow!("connection closed before message completed")
        .context("HTTP execute request failed");
    let diagnostic = ordinary_observation_diagnostic(60001, "exited (signal: 9)", &error);
    assert!(diagnostic.contains("after 60001ms"));
    assert!(diagnostic.contains("daemon_before_drop=exited (signal: 9)"));
    assert!(diagnostic.contains(
        "error_chain=HTTP execute request failed: connection closed before message completed"
    ));
    assert!(diagnostic.ends_with("do not relaunch"));
}

#[test]
fn ordinary_observation_diagnostic_bounds_multibyte_error_text() {
    let error = anyhow::anyhow!("{}", "界".repeat(9000));
    let diagnostic = ordinary_observation_diagnostic(1, "running at observation", &error);
    assert!(diagnostic.contains("daemon_before_drop=running at observation"));
    assert!(diagnostic.contains("[diagnostic truncated]"));
    assert!(diagnostic.chars().count() < 8400);
    assert!(diagnostic.len() < 4 * 8400);
}

#[tokio::test]
async fn ordinary_relay_survives_disconnected_tls_client() -> anyhow::Result<()> {
    use ryeos_external_candidate_supervisor::test_support::TEST_CA_DER_BASE64;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let relay = OrdinaryControllerRelay::start(listener, upstream.local_addr()?)?;
    // EOF before TLS negotiation must discard only this connection.
    drop(tokio::net::TcpStream::connect(address).await?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(
        STANDARD.decode(TEST_CA_DER_BASE64)?,
    ))?;
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let stream = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                tokio::net::TcpStream::connect(address).await?,
            )
            .await
            .map_err(anyhow::Error::from)
    })
    .await
    .context("relay failed to accept a new TLS connection after EOF")??;
    assert!(!relay.0.is_finished());
    drop(stream);
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn public_ordinary_external_tool_uses_captured_runtime_and_authenticated_channel()
-> anyhow::Result<()> {
    let OrdinaryPublicFixture {
        mut harness,
        project,
        provider: _provider,
        relay: _relay,
        snapshot_hash,
        guest: _guest,
    } = prepare_public_ordinary_fixture(true).await?;
    let snapshot_hash = snapshot_hash.as_str();
    let observation_timer = lillux::time::MonotonicTimer::start();
    let observed = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        harness.post_json(
            "/execute",
            ordinary_direct::request(project.path(), snapshot_hash, ExecutionResponse::Wait)?,
        ),
    )
    .await;
    let (status, response) = match observed {
        Ok(Ok(response)) => response,
        failure => {
            let elapsed_ms = observation_timer.elapsed().as_millis();
            // Observe the existing harness-owned child before its Drop kills
            // it. This is diagnostic evidence, not a lifecycle operation or
            // permission to retry the possibly accepted execution.
            let daemon_before_drop = match harness.child.try_wait() {
                Ok(Some(status)) => format!("exited ({status})"),
                Ok(None) => "running at observation".to_owned(),
                Err(error) => format!("exit observation failed ({error})"),
            };
            let error = match failure {
                Ok(Err(error)) => error,
                Err(error) => {
                    anyhow::Error::new(error).context("ordinary execution observation timed out")
                }
                Ok(Ok(_)) => unreachable!("successful response handled above"),
            };
            anyhow::bail!(ordinary_observation_diagnostic(
                elapsed_ms,
                &daemon_before_drop,
                &error,
            ));
        }
    };
    eprintln!("ordinary external public response: {status}: {response}");
    if !status.is_success() {
        let report = failure_report::failure_report(&harness, &response.to_string()).await;
        anyhow::bail!("ordinary admission failed: {response}{report}");
    }
    anyhow::ensure!(
        response.pointer("/thread/status") == Some(&json!("completed"))
            && response.pointer("/result/outcome_code") == Some(&json!("exit:0"))
            && response.pointer("/result/error") == Some(&Value::Null),
        "ordinary execution did not complete: {response}"
    );
    let authority: ryeos_state::objects::ExecutionProjectAuthority =
        serde_json::from_value(response["thread"]["project_authority"].clone())?;
    let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
        base_snapshot_hash,
        ..
    } = authority
    else {
        anyhow::bail!("ordinary external consumer lost its pinned generation")
    };
    assert_eq!(base_snapshot_hash, snapshot_hash);
    anyhow::ensure!(
        response
            .pointer("/result/result")
            .is_some_and(|output| output.to_string().contains("selected-runtime-program-v1")),
        "actual target output missing"
    );
    ordinary_evidence::verify(
        &harness.state_path,
        &response["thread"],
        &response["result"]["result"],
        &response["result"]["artifacts"],
        snapshot_hash,
    )?;
    Ok(())
}
