//! What a failed external Tool run left behind: the child thread's
//! diagnostics and record, and the daemon's own lines for it, so one failed
//! run is enough to name the cause.

use super::*;

fn thread_ids(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut ids: Vec<String> = Vec::new();
    let mut at = 0;
    while let Some(found) = text[at..].find("T-") {
        let start = at + found;
        let end = start
            + 2
            + bytes[start + 2..]
                .iter()
                .take_while(|byte| byte.is_ascii_hexdigit() || **byte == b'-')
                .count();
        let id = &text[start..end];
        if id.len() == 38 && !ids.iter().any(|seen| seen == id) {
            ids.push(id.to_owned());
        }
        at = end.max(start + 2);
    }
    ids
}

/// Diagnostics, record and daemon lines for every thread id named in `failure`.
pub async fn failure_report(harness: &DaemonHarness, failure: &str) -> String {
    let stderr = harness.stderr_so_far();
    let mut report = String::new();
    for id in thread_ids(failure) {
        let diagnostics = production_service(
            harness,
            "service:threads/diagnostics",
            json!({"thread_id": id}),
        )
        .await
        .unwrap_or(Value::Null);
        let record = production_service(harness, "service:threads/get", json!({"thread_id": id}))
            .await
            .unwrap_or(Value::Null);
        let lines: Vec<&str> = stderr.lines().filter(|line| line.contains(&id)).collect();
        report.push_str(&format!(
            "\n== failed thread {id}\ndiagnostics: {diagnostics}\nrecord: {record}\ndaemon lines naming it ({}):\n{}\n",
            lines.len(),
            lines[lines.len().saturating_sub(80)..].join("\n"),
        ));
    }
    let run_lines: Vec<&str> = stderr
        .lines()
        .filter(|line| {
            (line.contains(" WARN ") || line.contains(" ERROR ")) && !line.starts_with('/')
        })
        .collect();
    report.push_str(&format!(
        "\n== daemon warnings and errors ({}), last 60:\n{}\n",
        run_lines.len(),
        run_lines[run_lines.len().saturating_sub(60)..].join("\n"),
    ));
    report
}

fn flatten(prefix: &str, value: &Value, out: &mut std::collections::BTreeMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                flatten(&format!("{prefix}/{key}"), inner, out);
            }
        }
        Value::Array(items) => {
            for (index, inner) in items.iter().enumerate() {
                flatten(&format!("{prefix}/{index}"), inner, out);
            }
        }
        other => {
            out.insert(prefix.to_owned(), other.to_string());
        }
    }
}

/// The capsule of the Tool a graph run dispatched: the subject its dispatch
/// effect is keyed on.
async fn dispatched_tool_capsule(
    harness: &DaemonHarness,
    chain: &Value,
) -> anyhow::Result<ryeos_state::objects::AdmittedLaunchCapsule> {
    let edges = chain
        .pointer("/edges")
        .or_else(|| chain.pointer("/chain/edges"))
        .and_then(Value::as_array)
        .context("chain edges")?;
    let child = edges
        .iter()
        .find_map(|edge| edge["target_thread_id"].as_str())
        .context("dispatched child")?;
    let record =
        production_service(harness, "service:threads/get", json!({"thread_id": child})).await?;
    let hash = record
        .pointer("/thread/admitted_launch_capsule_hash")
        .and_then(Value::as_str)
        .context("child capsule hash")?;
    ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
        lillux::CasStore::new(harness.state_path.join(".ryeos/state/objects"))
            .get_object(hash)?
            .context("retained child capsule")?,
    )
}

/// What differs between the capsules of the Tool two graph runs dispatched, in the parts a dispatch-effect
/// identity digests: the launch authority and the caller authority.
pub async fn effect_identity_diff(
    harness: &DaemonHarness,
    first: &Value,
    second: &Value,
) -> String {
    let result = async {
        let a = dispatched_tool_capsule(harness, first).await?;
        let b = dispatched_tool_capsule(harness, second).await?;
        let mut report = format!(
            "launch_authority_digest {} / {}\ncaller_authority_digest {} / {}\n",
            a.launch_authority().replay_digest()?,
            b.launch_authority().replay_digest()?,
            a.dispatch_effect_caller_authority_digest()?,
            b.dispatch_effect_caller_authority_digest()?,
        );
        let (mut left, mut right) = (Default::default(), Default::default());
        flatten(
            "launch",
            &serde_json::to_value(a.launch_authority())?,
            &mut left,
        );
        flatten(
            "launch",
            &serde_json::to_value(b.launch_authority())?,
            &mut right,
        );
        for field in [
            "planning_principal",
            "handler_context",
            "current_site_id",
            "origin_site_id",
        ] {
            flatten(
                &format!("caller/{field}"),
                &a.sealed_invocation[field],
                &mut left,
            );
            flatten(
                &format!("caller/{field}"),
                &b.sealed_invocation[field],
                &mut right,
            );
        }
        let keys: std::collections::BTreeSet<&String> = left.keys().chain(right.keys()).collect();
        let mut shown = 0;
        for key in keys {
            let (x, y) = (left.get(key), right.get(key));
            if x != y && shown < 40 {
                let cut = |value: Option<&String>| {
                    value.map_or("<absent>".to_owned(), |text| {
                        text.chars().take(160).collect()
                    })
                };
                report.push_str(&format!("differs {key}: {} / {}\n", cut(x), cut(y)));
                shown += 1;
            }
        }
        Ok::<_, anyhow::Error>(report)
    }
    .await;
    result.unwrap_or_else(|error| format!("capsule comparison failed: {error:#}"))
}

/// The origin chain a thread's own admitted capsule carries.
pub async fn own_origin_chain(
    harness: &DaemonHarness,
    thread_id: &str,
) -> anyhow::Result<Option<String>> {
    let record = production_service(
        harness,
        "service:threads/get",
        json!({"thread_id": thread_id}),
    )
    .await?;
    let hash = record
        .pointer("/thread/admitted_launch_capsule_hash")
        .and_then(Value::as_str)
        .context("thread capsule hash")?;
    let capsule = ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
        lillux::CasStore::new(harness.state_path.join(".ryeos/state/objects"))
            .get_object(hash)?
            .context("retained capsule")?,
    )?;
    Ok(capsule.launch_authority().evaluator_origin_chain)
}

/// The origin chain of the Tool a graph run dispatched.
pub async fn dispatched_tool_origin_chain(
    harness: &DaemonHarness,
    chain: &Value,
) -> anyhow::Result<Option<String>> {
    Ok(dispatched_tool_capsule(harness, chain)
        .await?
        .launch_authority()
        .evaluator_origin_chain)
}
