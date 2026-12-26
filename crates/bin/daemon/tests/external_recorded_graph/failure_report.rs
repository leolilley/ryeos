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

fn root_capsule(
    state: &Path,
    chain: &Value,
    root: &str,
) -> anyhow::Result<ryeos_state::objects::AdmittedLaunchCapsule> {
    let threads = chain
        .pointer("/threads")
        .or_else(|| chain.pointer("/chain/threads"))
        .and_then(Value::as_array)
        .context("chain threads")?;
    let hash = threads
        .iter()
        .find(|thread| thread["thread_id"] == root)
        .and_then(|thread| thread["admitted_launch_capsule_hash"].as_str())
        .context("root capsule hash")?;
    ryeos_state::objects::AdmittedLaunchCapsule::from_current_value(
        lillux::CasStore::new(state.join(".ryeos/state/objects"))
            .get_object(hash)?
            .context("retained root capsule")?,
    )
}

/// What differs between two root capsules in the parts a dispatch-effect
/// identity digests: the launch authority and the caller authority.
pub fn effect_identity_diff(state: &Path, first: (&Value, &str), second: (&Value, &str)) -> String {
    let result = (|| -> anyhow::Result<String> {
        let a = root_capsule(state, first.0, first.1)?;
        let b = root_capsule(state, second.0, second.1)?;
        let mut report = format!(
            "launch_authority_digest {} / {}\ncaller_authority_digest {} / {}\n",
            a.launch_authority_digest()?,
            b.launch_authority_digest()?,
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
        Ok(report)
    })();
    result.unwrap_or_else(|error| format!("capsule comparison failed: {error:#}"))
}
