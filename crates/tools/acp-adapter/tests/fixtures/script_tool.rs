//! A scripted protocol peer for the adapter's tests. It shows the mechanism
//! only: it speaks whichever generation its script writes, from a JSON array
//! of steps named by `ACP_SCRIPT`, and appends every line it receives to the
//! file named by `ACP_SCRIPT_LOG`.
//!
//! Steps:
//! - `{"expect": M}`: read until a message with method `M`; keep its id.
//! - `{"reply": M, "result": V}`: answer the kept id of `M` with `V`.
//! - `{"send": MESSAGE}`: write `MESSAGE`.
//! - `{"send_raw": TEXT}`: write `TEXT` as one line, JSON or not.
//! - `{"expect_response": ID}`: read until the response with id `ID`.
//! - `{"sleep_ms": N}`: wait.
//! - `{"spawn_sleeper": true}`: start a copy of this program (named by
//!   `ACP_SCRIPT_SELF`) that only sleeps, in this program's process group,
//!   and write this program's pid (its group) and the copy's pid to the file
//!   named by `ACP_SLEEPER_PID`.
//! - `{"ignore_input": true}`: read and log until the input closes, then
//!   sleep without end.
//! - `{"exit": N}`: exit with status `N`.
//!
//! When the steps run out it reads and logs until its input closes.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--sleeper") {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let script: Vec<Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("ACP_SCRIPT").expect("ACP_SCRIPT")).expect("read script"),
    )
    .expect("script is a JSON array");
    let log_path = std::env::var("ACP_SCRIPT_LOG").expect("ACP_SCRIPT_LOG");
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .expect("open log");
    let mut input = BufReader::new(std::io::stdin()).lines();
    let mut output = std::io::stdout();
    let mut held: HashMap<String, Value> = HashMap::new();
    let mut next = |log: &mut std::fs::File| -> Option<Value> {
        let line = input.next()?.ok()?;
        writeln!(log, "{line}").expect("log");
        log.flush().expect("log");
        serde_json::from_str(&line).ok()
    };
    for step in script {
        if let Some(method) = step.get("expect").and_then(Value::as_str) {
            loop {
                let Some(message) = next(&mut log) else {
                    return;
                };
                if message.get("method").and_then(Value::as_str) == Some(method) {
                    if let Some(id) = message.get("id") {
                        held.insert(method.to_owned(), id.clone());
                    }
                    break;
                }
            }
        } else if let Some(method) = step.get("reply").and_then(Value::as_str) {
            let id = held.get(method).cloned().unwrap_or(Value::Null);
            write(&mut output, json!({"id": id, "result": step["result"]}));
        } else if let Some(message) = step.get("send") {
            write(&mut output, message.clone());
        } else if let Some(text) = step.get("send_raw").and_then(Value::as_str) {
            writeln!(output, "{text}").expect("write");
            output.flush().expect("flush");
        } else if let Some(id) = step.get("expect_response") {
            loop {
                let Some(message) = next(&mut log) else {
                    return;
                };
                if message.get("method").is_none() && message.get("id") == Some(id) {
                    break;
                }
            }
        } else if let Some(millis) = step.get("sleep_ms").and_then(Value::as_u64) {
            std::thread::sleep(Duration::from_millis(millis));
        } else if step.get("spawn_sleeper").is_some() {
            let program = std::env::var("ACP_SCRIPT_SELF").expect("ACP_SCRIPT_SELF");
            let child = Command::new(program)
                .arg("--sleeper")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .expect("start sleeper");
            std::fs::write(
                std::env::var("ACP_SLEEPER_PID").expect("ACP_SLEEPER_PID"),
                format!("{} {}", std::process::id(), child.id()),
            )
            .expect("write sleeper pid");
        } else if step.get("ignore_input").is_some() {
            while next(&mut log).is_some() {}
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        } else if let Some(code) = step.get("exit").and_then(Value::as_i64) {
            std::process::exit(code as i32);
        } else {
            panic!("unknown script step {step}");
        }
    }
    while next(&mut log).is_some() {}
}

fn write(output: &mut std::io::Stdout, mut message: Value) {
    message["jsonrpc"] = json!("2.0");
    let mut line = serde_json::to_vec(&message).expect("encode");
    line.push(b'\n');
    output.write_all(&line).expect("write");
    output.flush().expect("flush");
}
