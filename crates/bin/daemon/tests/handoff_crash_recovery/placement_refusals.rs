//! The four worker-placement services on a real second site: each refuses a
//! source node whose grant lacks that verb's own capability while holding the
//! other three, the refusal leaves nothing on the target, and a completed
//! adoption is recorded against the person who placed the worker.
//!
//! These tests never take the host-unqualified skip: a host that cannot give
//! the process scopes fails them.

use super::*;

const PLACEMENT_VERBS: [&str; 4] = ["preflight", "prepare", "adopt", "abort"];

fn placement_capability(verb: &str) -> String {
    format!("ryeos.execute.service.worker-placements/{verb}")
}

fn placement_item_ref(verb: &str) -> Result<&'static str> {
    Ok(match verb {
        "preflight" => "service:worker-placements/preflight",
        "prepare" => "service:worker-placements/prepare",
        "adopt" => "service:worker-placements/adopt",
        "abort" => "service:worker-placements/abort",
        other => anyhow::bail!("no worker-placements verb {other}"),
    })
}

/// The scopes the source node holds on the target, without one verb's.
fn node_scopes_without(verb: Option<&str>) -> Vec<String> {
    let mut scopes = vec![
        "ryeos.execute.service.objects/get".to_owned(),
        "ryeos.execute.service.objects/closure/get".to_owned(),
    ];
    scopes.extend(
        PLACEMENT_VERBS
            .iter()
            .filter(|each| Some(**each) != verb)
            .map(|each| placement_capability(each)),
    );
    scopes
}

/// Replace the source node's grant on the target and bring the target back.
async fn restart_target_with_node_scopes(
    handoff: &mut RealPortableHandoff,
    scopes: &[String],
) -> Result<()> {
    handoff.target.kill_daemon().await?;
    wait_for_state_lock_release(&handoff.target.state_path).await?;
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    // The writer refuses a fingerprint that already has a grant: take the
    // source node's current grant away, then write the one this step wants.
    let grant = handoff
        .target
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
        .join(format!("{}.toml", handoff.source_fixture.node_fp()));
    std::fs::remove_file(&grant)
        .with_context(|| format!("remove the source node's grant {}", grant.display()))?;
    authorize_remote_node(
        &handoff.target.state_path,
        &handoff.target_fixture,
        &handoff.source_fixture,
        &handoff.source_site_id,
        &scopes,
    )?;
    handoff
        .target
        .respawn_with(|command| {
            command.env("HOSTNAME", "handoff-target");
        })
        .await?;
    handoff.refresh_routes()
}

/// Call one placement service on the target as the source node, with no
/// parameters: the capability is judged before the parameters are read.
async fn call_placement_verb(
    handoff: &RealPortableHandoff,
    verb: &str,
) -> Result<(reqwest::StatusCode, serde_json::Value)> {
    let body = serde_json::json!({
        "item_ref": placement_item_ref(verb)?,
        "ref_bindings": {},
        "project_path": null,
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body)?;
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", handoff.target.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &handoff.source_fixture.node,
        &handoff.target_fixture.node,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let body = response
        .json()
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    Ok((status, body))
}

/// What the target holds that a placement would write: its stored objects and
/// its handoff job for the chain.
/// Whether the target holds a handoff job for the placed chain. Object counts
/// are not compared: every daemon start writes its own boot records.
fn target_has_handoff_job(handoff: &RealPortableHandoff) -> Result<bool> {
    let store = open_daemon_state(&handoff.target.state_path)?;
    let job = find_handoff_job(
        &store,
        &handoff.checkpoint.chain_root_id,
        WorkerHandoffJobRole::Target,
    )?;
    Ok(job.is_some())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn each_placement_verb_refuses_a_source_node_without_its_own_capability() -> Result<()> {
    settled_or_host_unqualified(
        each_placement_verb_refuses_a_source_node_without_its_own_capability_on_qualified_host()
            .await,
    )
}

async fn each_placement_verb_refuses_a_source_node_without_its_own_capability_on_qualified_host()
-> Result<()> {
    let mut handoff = start_real_portable_handoff().await?;
    for verb in PLACEMENT_VERBS {
        restart_target_with_node_scopes(&mut handoff, &node_scopes_without(Some(verb))).await?;
        handoff.target.kill_daemon().await?;
        wait_for_state_lock_release(&handoff.target.state_path).await?;
        let before = target_has_handoff_job(&handoff)?;
        handoff
            .target
            .respawn_with(|command| {
                command.env("HOSTNAME", "handoff-target");
            })
            .await?;
        handoff.refresh_routes()?;

        let (status, body) = call_placement_verb(&handoff, verb).await?;
        let text = body.to_string();
        anyhow::ensure!(
            status == reqwest::StatusCode::FORBIDDEN
                && body["error_code"] == "missing_required_capability"
                && body["required_capability"] == placement_capability(verb).as_str(),
            "{verb} without its capability was not refused as a missing {}: {status} {text}",
            placement_capability(verb)
        );
        for other in PLACEMENT_VERBS.iter().filter(|other| **other != verb) {
            anyhow::ensure!(
                !text.contains(&placement_capability(other)),
                "{verb}'s refusal named another verb's capability ({other}): {text}"
            );
        }

        handoff.target.kill_daemon().await?;
        wait_for_state_lock_release(&handoff.target.state_path).await?;
        anyhow::ensure!(
            target_has_handoff_job(&handoff)? == before,
            "the refused {verb} changed the target's handoff job"
        );
    }

    // The control: with every capability the same four calls are judged on
    // their parameters, not refused for a missing capability.
    restart_target_with_node_scopes(&mut handoff, &node_scopes_without(None)).await?;
    for verb in PLACEMENT_VERBS {
        let (status, body) = call_placement_verb(&handoff, verb).await?;
        let text = body.to_string();
        anyhow::ensure!(
            !text.contains(&placement_capability(verb)),
            "{verb} with every capability was still refused for it: {status} {text}"
        );
        anyhow::ensure!(
            !status.is_success(),
            "{verb} accepted a request with no parameters: {status} {text}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn an_adopted_placement_is_recorded_against_the_placing_person() -> Result<()> {
    settled_or_host_unqualified(
        an_adopted_placement_is_recorded_against_the_placing_person_on_qualified_host().await,
    )
}

async fn an_adopted_placement_is_recorded_against_the_placing_person_on_qualified_host()
-> Result<()> {
    let mut handoff = start_real_portable_handoff().await?;
    let (preflight_id, successor_id) = handoff.preflight().await?;
    handoff.target.kill_daemon().await?;
    handoff
        .target
        .respawn_with(|command| {
            command.env("HOSTNAME", "handoff-target");
        })
        .await?;
    handoff.refresh_routes()?;
    let (status, response) = handoff.handoff(&preflight_id).await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "handoff returned {status}: {response}"
    );
    handoff.target.kill_daemon().await?;
    wait_for_state_lock_release(&handoff.target.state_path).await?;
    let store = open_daemon_state(&handoff.target.state_path)?;
    let record = store
        .job_attestation_record(&successor_id)?
        .context("the adopted successor carries no attestation on the target")?;
    let placing_person = format!("fp:{}", handoff.source_fixture.user_fp());
    anyhow::ensure!(
        record.requested_by.as_deref() == Some(placing_person.as_str()),
        "the adopted placement is recorded against {:?}, not the placing person {placing_person}",
        record.requested_by
    );
    Ok(())
}
