//! Test-only worker executable behind `ryeosd::test_support::local_worker_route`.
//!
//! It is built statically (`-C target-feature=+crt-static`): a worker of a
//! `persistent_session` route runs with the captured-execution filesystem
//! ceiling, which mounts no system directory, so a dynamically linked program
//! has no loader to start from.
//!
//! It speaks the persistent-session wire protocol (4-byte big-endian length,
//! one JSON frame) on the socket the daemon passes in `RYEOS_SESSION_FD`:
//! it sends `ready`, then answers every `request` frame with one `delta`
//! frame carrying the answer text and one `final` frame holding the same
//! fixed answer text, which also names this process, the clock and the
//! request's position in it, so two live answers never carry equal bytes.
//! A `cancel` frame is answered with an `error` frame.
//!
//! It is a contract fixture, not a model.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;

use anyhow::{Context as _, Result, bail};
use serde_json::{Value, json};

const PROTOCOL: &str = "ryeos.persistent-session";

fn send(channel: &mut File, kind: &str, request_id: Value, body: Value) -> Result<()> {
    let frame = json!({
        "protocol": PROTOCOL,
        "version": 1,
        "kind": kind,
        "request_id": request_id,
        "body": body,
    });
    let bytes = serde_json::to_vec(&frame)?;
    channel.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    channel.write_all(&bytes)?;
    channel.flush()?;
    Ok(())
}

fn receive(channel: &mut File) -> Result<Option<Value>> {
    let mut length = [0_u8; 4];
    match channel.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let mut bytes = vec![0_u8; u32::from_be_bytes(length) as usize];
    channel.read_exact(&mut bytes)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn main() -> Result<()> {
    let descriptor: i32 = std::env::var("RYEOS_SESSION_FD")
        .context("RYEOS_SESSION_FD is absent")?
        .parse()
        .context("RYEOS_SESSION_FD is not a number")?;
    // SAFETY: the daemon hands this process exactly this inherited descriptor
    // and nothing else owns it here.
    let mut channel = unsafe { File::from_raw_fd(descriptor) };
    send(&mut channel, "ready", Value::Null, Value::Null)?;
    let mut served = 0_u32;
    while let Some(frame) = receive(&mut channel)? {
        let request_id = frame["request_id"].clone();
        match frame["kind"].as_str() {
            Some("request") => {
                served += 1;
                let digest = frame["body"]["request_body_sha256"]
                    .as_str()
                    .context("request frame has no body digest")?;
                // The worker runs in its own process namespace, so its process
                // id is 1 every time: the clock makes each contact's text its own.
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .context("the clock is before the Unix epoch, so a live answer cannot be told from a replay")?
                    .as_nanos();
                let text = format!(
                    "local route fixture answer from process {} at {nanos} request {served}",
                    std::process::id()
                );
                // The runtime refuses a final answer whose text differs from
                // the deltas streamed before it, so the answer is streamed
                // first, as one text delta.
                send(
                    &mut channel,
                    "delta",
                    request_id.clone(),
                    json!({"kind": "text_delta", "text": text}),
                )?;
                send(
                    &mut channel,
                    "final",
                    request_id,
                    json!({
                        "answer": {
                            "message": {"role": "assistant", "parts": [{"type": "text", "text": text}]},
                            "finish_reason": "stop",
                        },
                        "usage": {"input_tokens": 1, "output_tokens": 1, "reasoning_tokens": null},
                        "response_id": format!("local-{}", &digest[..24.min(digest.len())]),
                    }),
                )?;
            }
            Some("cancel") => send(
                &mut channel,
                "error",
                request_id,
                json!({"message": "cancelled"}),
            )?,
            other => bail!("unexpected frame kind {other:?}"),
        }
    }
    Ok(())
}
