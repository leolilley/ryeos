//! A stand-in persistent-session worker for the garbage-collection node proof.
//!
//! The worker also answers the three credential routes of the login ceremony
//! with a fixed fake account.
//!
//! The worker speaks the trusted structured-session protocol on the channel
//! the daemon hands it, answers every request at once, and holds each
//! `session.turn` until the proof releases it with a file. The proof is the
//! only caller: nothing in the daemon names this binary.
//!
//! The first argument is the profile entry the daemon passes every worker; the
//! second is the directory the proof reads its gates from. For turn
//! `n` the worker creates `turn-<n>.started` there and answers once
//! `turn-<n>.release` exists, so a held turn is a file handshake and never a
//! sleep.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::{Value, json};

/// The id the worker gives its one session.
const SESSION_ID: &str = "live-session-stub-session";
/// The id the worker gives its one fake login.
const LOGIN_ID: &str = "live-session-stub-login";
/// How long a turn is held when the proof never releases it. A turn that
/// outlives it answers with an error, never a success.
const HELD_TURN_LIMIT: Duration = Duration::from_secs(300);
const POLL: Duration = Duration::from_millis(20);

fn read_exact(channel: &mut fs::File, size: usize) -> Result<Option<Vec<u8>>> {
    let mut buffer = vec![0u8; size];
    let mut filled = 0;
    while filled < size {
        let read = channel.read(&mut buffer[filled..])?;
        if read == 0 {
            return Ok(None);
        }
        filled += read;
    }
    Ok(Some(buffer))
}

fn receive(channel: &mut fs::File) -> Result<Option<Value>> {
    let Some(header) = read_exact(channel, 4)? else {
        return Ok(None);
    };
    let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let Some(body) = read_exact(channel, size)? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&body)?))
}

fn send(channel: &mut fs::File, kind: &str, request_id: &Value, body: Value) -> Result<()> {
    let raw = serde_json::to_vec(&json!({
        "protocol": "ryeos.structured-session",
        "version": 2,
        "kind": kind,
        "request_id": request_id,
        "body": body,
    }))?;
    let mut framed = u32::try_from(raw.len())?.to_be_bytes().to_vec();
    framed.extend_from_slice(&raw);
    channel.write_all(&framed)?;
    Ok(())
}

fn hold_turn(gates: &Path, turn: u32) -> Result<bool> {
    fs::File::create(gates.join(format!("turn-{turn}.started")))?;
    let release = gates.join(format!("turn-{turn}.release"));
    let deadline = Instant::now() + HELD_TURN_LIMIT;
    while !release.exists() && Instant::now() < deadline {
        std::thread::sleep(POLL);
    }
    Ok(release.exists())
}

fn channel() -> Result<fs::File> {
    let number: i32 = std::env::var("RYEOS_SESSION_FD")
        .context("RYEOS_SESSION_FD is not set")?
        .parse()
        .context("RYEOS_SESSION_FD is not a descriptor number")?;
    // SAFETY: the daemon passes this descriptor to the worker alone and
    // names it in RYEOS_SESSION_FD; nothing else in this process owns it.
    Ok(fs::File::from(unsafe { OwnedFd::from_raw_fd(number) }))
}

fn main() -> Result<()> {
    let gates: PathBuf = std::env::args_os()
        .nth(2)
        .map(PathBuf::from)
        .context("the gates directory is the second argument, after the profile entry")?;
    let boot = std::env::var("RYEOS_SESSION_BOOT_IDENTITY")
        .context("RYEOS_SESSION_BOOT_IDENTITY is not set")?;
    let home = PathBuf::from(
        std::env::var_os("RYEOS_WORKLOAD_HOME").context("RYEOS_WORKLOAD_HOME is not set")?,
    );
    fs::create_dir_all(home.join("sessions"))?;
    fs::write(
        home.join("sessions").join(format!("{SESSION_ID}.json")),
        serde_json::to_vec(&json!({"session_id": SESSION_ID, "sequence": 1}))?,
    )?;
    let mut channel = channel()?;
    send(
        &mut channel,
        "ready",
        &Value::Null,
        json!({"boot_identity": boot}),
    )?;
    let mut turns = 0u32;
    while let Some(frame) = receive(&mut channel)? {
        let request_id = frame["request_id"].clone();
        match frame["kind"].as_str() {
            Some("request") => {
                if frame["body"]["route_id"] == "session.turn" {
                    turns += 1;
                    if !hold_turn(&gates, turns)? {
                        send(
                            &mut channel,
                            "error",
                            &request_id,
                            json!({"message": format!("turn {turns} was never released")}),
                        )?;
                        continue;
                    }
                }
                // The login ceremony: the two credential routes answer a fixed
                // fake account, and nothing is read from or written to a real
                // provider.
                let answer = match frame["body"]["route_id"].as_str() {
                    Some("credential.login.start") => json!({
                        "response": {"result": {"type": "fixtureLogin", "loginId": LOGIN_ID}},
                        "session_observations": [{
                            "kind": "credential_enrollment_started",
                            "login_id": LOGIN_ID,
                            "ttl_seconds": 900,
                        }],
                        "result_retention": "ephemeral",
                    }),
                    Some("credential.account.read") => json!({
                        "response": {"result": {"account": {
                            "type": "fixture",
                            "email": "fixture@example.test",
                        }}},
                        "session_observations": [{
                            "kind": "credential_enrollment_observed",
                            "account": {"type": "fixture", "email": "fixture@example.test"},
                        }],
                        "result_retention": "ephemeral",
                    }),
                    Some("credential.login.cancel") => json!({
                        "response": {"result": {"cancelled": true}},
                        "session_observations": [{
                            "kind": "credential_enrollment_cancelled",
                            "login_id": LOGIN_ID,
                        }],
                        "result_retention": "ephemeral",
                    }),
                    _ => json!({
                        "response": {"result": {"session_id": SESSION_ID}},
                        "session_observations": [{"kind": "remote_thread", "id": SESSION_ID}],
                        "result_retention": "durable",
                    }),
                };
                send(&mut channel, "final", &request_id, answer)?;
            }
            Some("cancel") => send(
                &mut channel,
                "error",
                &request_id,
                json!({"message": "cancelled"}),
            )?,
            // A frame kind this worker does not act on is ignored, as the
            // daemon's in-repo fixture ignores it; the kind goes to stderr so
            // a thread's error text can name it.
            other => eprintln!("live-session-worker: ignoring frame kind {other:?}"),
        }
    }
    Ok(())
}
