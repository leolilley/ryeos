//! Throwaway: find the capabilities the remote worker workflow's start asks of
//! the target, one refusal at a time.

use ryeosd::test_support as common;

use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::remote_delegation_e2e::{HostedExtra, Pair, start_pair_with_hosted_extra};
use super::remote_worker_run_refusals_e2e::{
    NODE_STATUS, WORKFLOW_REF, start_workflow_with, write_signed,
};
use super::remote_worker_stub;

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

/// The shipped workflow graph's shape over the stub worker: one bounded turn,
/// then the signed return naming that turn's terminal thread.
fn stub_workflow_graph() -> String {
    format!(
        r#"category: ryeos/development
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.worker_execution.claude-code/bounded-turn
      - ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
config:
  start: run
  max_steps: 2
  on_error: fail
  nodes:
    run:
      node_type: action
      effects: live
      cache_result: false
      follow: true
      action:
        item_id: {item}
        ref_bindings:
          environment: {environment}
        product_selections: "${{inputs.target_product_selections}}"
        params:
          goal: "${{inputs.goal}}"
          credential_profile_id: "${{inputs.credential_profile_id}}"
      assign:
        candidate_terminal_thread_id: "${{dispatch.child_thread_id}}"
      next: {{type: unconditional, to: done}}
    done:
      node_type: return
      output:
        schema: ryeos.remote_worker_workflow_graph_result.v1
        candidate_terminal_thread_id: "${{state.candidate_terminal_thread_id}}"
"#,
        item = remote_worker_stub::TURN_ITEM,
        environment = remote_worker_stub::ENVIRONMENT_REF,
    )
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
        &stub_workflow_graph(),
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
        let plant_stub = |state_path: &Path, fixture: &common::fast_fixture::FastFixture| {
            remote_worker_stub::plant(state_path, fixture)
        };
        let pair = start_pair_with_hosted_extra(
            project.path(),
            &refs,
            target.path(),
            &HostedExtra { plant: &plant_stub },
        )
        .await?;
        let status = hosted_status(&pair).await?;
        let isolation = status
            .pointer("/result/isolation")
            .with_context(|| format!("no isolation in hosted status: {status}"))?;
        let fs_mode = isolation["filesystem_mode"].clone();
        let net_mode = isolation["network_mode"].clone();
        plant(project.path(), &fs_mode, &net_mode)?;
        let u1 = common::fast_fixture::user_signing_key();
        pair.delegate(&u1, &refs).await?;
        let (code, body) = start_workflow_with(
            &pair,
            project.path(),
            true,
            remote_worker_stub::CREDENTIAL_PROFILE_ID,
            json!({
                "session_start_payload": {"stub": {}},
                "turn_start_payload": {
                    "prompt": "Summarise the project in one short line.",
                    "stub": {"outcome": "completed", "text": "answer text"}
                }
            }),
        )
        .await?;
        log.push(format!(
            "round {round} scopes={scopes:?} fs={fs_mode} net={net_mode}\n  -> {code} {}",
            body.to_string().chars().take(900).collect::<String>()
        ));
        let (code, body) = if code.is_success()
            && let Some(work_id) = body
                .pointer("/result/source_work_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        {
            let mut last = (code, body);
            for step in 0..45 {
                let (c, b) = pair
                    .origin_service(
                        &u1,
                        "service:remote-worker-workflows/resume",
                        json!({"source_work_id": work_id}),
                    )
                    .await?;
                log.push(format!(
                    "  resume {step} -> {c} {}",
                    b.to_string().chars().take(1500).collect::<String>()
                ));
                let running = b.pointer("/result/state").and_then(Value::as_str) == Some("running");
                if c == reqwest::StatusCode::INTERNAL_SERVER_ERROR {
                    let tail = pair.origin.stderr_tail(400);
                    let causes: Vec<&str> = tail
                        .lines()
                        .filter(|line| {
                            line.contains("ERROR")
                                || line.contains("WARN")
                                || line.contains("resume")
                                || line.contains("workflow")
                        })
                        .collect();
                    let start = causes.len().saturating_sub(25);
                    let _ = std::fs::create_dir_all(target.path().join(".ryeos"));
                    if let Ok((lc, lb)) = pair
                        .hosted
                        .post_execute(
                            "service:threads/list",
                            target.path().to_str().unwrap_or_default(),
                            json!({"limit": 20}),
                        )
                        .await
                    {
                        let ids: Vec<String> = lb
                            .to_string()
                            .split('"')
                            .filter(|w| w.starts_with("T-"))
                            .map(str::to_owned)
                            .collect();
                        log.push(format!(
                            "  hosted threads {lc} {}",
                            lb.to_string().chars().take(3000).collect::<String>()
                        ));
                        for id in ids.iter().take(8) {
                            if let Ok((gc, gb)) = pair
                                .hosted
                                .post_execute(
                                    "service:threads/get",
                                    target.path().to_str().unwrap_or_default(),
                                    json!({"thread_id": id}),
                                )
                                .await
                            {
                                log.push(format!(
                                    "  hosted thread {id} {gc} item={} authority={}",
                                    gb.pointer("/result/thread/item_ref")
                                        .unwrap_or(&Value::Null),
                                    gb.pointer("/result/thread/project_authority")
                                        .unwrap_or(&Value::Null)
                                ));
                            }
                        }
                    }
                    let hosted_tail = pair.hosted.stderr_tail(2500);
                    let hosted: Vec<&str> = hosted_tail
                        .lines()
                        .filter(|line| {
                            let lower = line.to_lowercase();
                            !lower.contains("contention")
                                && [
                                    "fail",
                                    "error",
                                    "stub",
                                    "dedicated",
                                    "worker",
                                    "refus",
                                    "denied",
                                ]
                                .iter()
                                .any(|word| lower.contains(word))
                        })
                        .collect();
                    log.push(format!(
                        "  hosted log:\n{}",
                        hosted
                            .iter()
                            .rev()
                            .take(25)
                            .rev()
                            .map(|line| line.chars().take(900).collect::<String>())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ));
                    log.push(format!(
                        "  origin log:\n{}",
                        causes[start..]
                            .iter()
                            .map(|line| line.chars().take(700).collect::<String>())
                            .collect::<Vec<_>>()
                            .join("\n")
                    ));
                }
                last = (c, b);
                if !c.is_success() || !running {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            last
        } else {
            (code, body)
        };
        let text = body.to_string();
        if let Some(rest) = text.split("uncovered `").nth(1) {
            let list = rest.split(". A thread").next().unwrap_or(rest);
            let mut added = false;
            for word in list.split('`') {
                if word.starts_with("ryeos.") && !scopes.iter().any(|s| s == word) {
                    scopes.push(word.to_owned());
                    added = true;
                }
            }
            if added {
                continue;
            }
        }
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
