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
