//! Throwaway: find the capabilities the remote worker workflow's start asks of
//! the target, one refusal at a time.

use ryeosd::test_support as common;

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::remote_delegation_e2e::{Pair, start_pair_with_remote_project};
use super::remote_worker_run_refusals_e2e::{
    NODE_STATUS, WORKFLOW_GRAPH, WORKFLOW_REF, start_workflow_with, write_signed,
};

async fn hosted_status(pair: &Pair) -> Result<Value> {
    let body = json!({
        "item_ref": "service:node/status",
        "ref_bindings": {},
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body)?;
    let mut request = pair
        .http
        .post(format!("http://{}/execute", pair.hosted.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &super::remote_delegation_e2e::hosted_operator_key(),
        &pair.hosted_fixture.node,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    Ok(request.send().await?.json().await?)
}

fn plant(project: &Path, fs_mode: &Value, net_mode: &Value) -> Result<()> {
    let publisher = common::fast_fixture::publisher_signing_key();
    let ai = project.join(".ryeos");
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), "name: remote-worker-run\n")?;
    let config = format!(
        "category: development/ryeos\nschema: ryeos.remote_worker_workflow.v3\ndriver: graph:ryeos/development/remote-worker\ntarget_requirements:\n  process_control: ordinary_subprocess\n  cleanup_authority: not_required\n  filesystem_mode: {fs_mode}\n  network_mode: {net_mode}\nref_bindings: {{}}\nparameters:\n  goal: \"${{inputs.task}}\"\n  credential_profile_id: \"${{inputs.credential_profile_id}}\"\n  target_product_selections: \"${{inputs.target_product_selections}}\"\n"
    );
    write_signed(
        &ai.join("config/development/ryeos/remote-worker.yaml"),
        &config,
        &publisher,
    )?;
    write_signed(
        &ai.join("graphs/ryeos/development/remote-worker.yaml"),
        WORKFLOW_GRAPH,
        &publisher,
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn x7_discovery() -> Result<()> {
    let project = tempfile::tempdir()?;
    // The checkout declares its name before the pair binds it.
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        "name: remote-worker-run\n",
    )?;
    let mut scopes: Vec<String> = vec![NODE_STATUS.to_owned()];
    let mut log = Vec::new();
    for round in 0..18 {
        let refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        let target = tempfile::tempdir()?;
        std::fs::write(
            target.path().join(".ryeos-fixture"),
            "remote project directory\n",
        )?;
        let pair = start_pair_with_remote_project(project.path(), &refs, target.path()).await?;
        let status = hosted_status(&pair).await?;
        let isolation = status
            .pointer("/result/isolation")
            .with_context(|| format!("no isolation in hosted status: {status}"))?;
        let fs_mode = isolation["filesystem_mode"].clone();
        let net_mode = isolation["network_mode"].clone();
        plant(project.path(), &fs_mode, &net_mode)?;
        let u1 = common::fast_fixture::user_signing_key();
        pair.delegate(&u1, &refs).await?;
        let (code, body) = start_workflow_with(&pair, project.path(), true).await?;
        log.push(format!(
            "round {round} scopes={scopes:?} fs={fs_mode} net={net_mode}\n  -> {code} {}",
            body.to_string().chars().take(900).collect::<String>()
        ));
        let text = body.to_string();
        let required = text
            .split("need one of: ")
            .nth(1)
            .or_else(|| text.split("missing required capability: ").nth(1))
            .or_else(|| text.split("fixed capability `").nth(1))
            .and_then(|rest| rest.split([')', ',', '"', '\\', ' ', '`']).next())
            .map(|word| word.trim().to_owned())
            .filter(|word| word.starts_with("ryeos."));
        match required {
            Some(capability) if !scopes.contains(&capability) => {
                let bare = capability
                    .split_whitespace()
                    .find(|word| word.starts_with("ryeos."))
                    .unwrap_or(&capability)
                    .to_owned();
                scopes.push(bare);
            }
            _ => break,
        }
    }
    panic!("DISCOVERY LOG\n{}", log.join("\n"));
}
