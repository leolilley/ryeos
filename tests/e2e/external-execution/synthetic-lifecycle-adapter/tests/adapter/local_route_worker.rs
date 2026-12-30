//! Control for the local-route worker: two live answers to the same request
//! must differ.
//!
//! The replay tests tell a replay from a second contact by the answer's bytes,
//! so those bytes have to differ whenever the worker is asked again. This
//! starts the worker twice on one request and compares what it answers.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn send(channel: &mut UnixStream, frame: &Value) {
    let bytes = serde_json::to_vec(frame).expect("frame");
    channel
        .write_all(&u32::try_from(bytes.len()).expect("length").to_be_bytes())
        .expect("write length");
    channel.write_all(&bytes).expect("write frame");
}

fn receive(channel: &mut UnixStream) -> Value {
    let mut length = [0_u8; 4];
    channel.read_exact(&mut length).expect("read length");
    let mut bytes = vec![0_u8; u32::from_be_bytes(length) as usize];
    channel.read_exact(&mut bytes).expect("read frame");
    serde_json::from_slice(&bytes).expect("frame is json")
}

/// One worker process, one request, the text of its final answer.
fn live_answer(digest: &str) -> String {
    let (mut ours, theirs) = UnixStream::pair().expect("socket pair");
    // The worker reads its channel from the descriptor named in
    // `RYEOS_SESSION_FD`; its standard input is descriptor 0.
    let mut worker = Command::new(env!("CARGO_BIN_EXE_ryeos-synthetic-local-route-worker"))
        .env("RYEOS_SESSION_FD", "0")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
        .spawn()
        .expect("start the worker");
    assert_eq!(receive(&mut ours)["kind"], "ready");
    send(
        &mut ours,
        &json!({
            "protocol": "ryeos.persistent-session",
            "version": 1,
            "kind": "request",
            "request_id": 1,
            "body": {"request_body_sha256": digest},
        }),
    );
    assert_eq!(receive(&mut ours)["kind"], "delta");
    let last = receive(&mut ours);
    assert_eq!(last["kind"], "final");
    let text = last["body"]["answer"]["message"]["parts"][0]["text"]
        .as_str()
        .expect("answer text")
        .to_owned();
    ours.shutdown(std::net::Shutdown::Write).expect("close");
    assert!(worker.wait().expect("worker ends").success());
    text
}

#[test]
fn two_live_answers_to_the_same_request_differ() {
    let digest = "ab".repeat(32);
    let first = live_answer(&digest);
    let second = live_answer(&digest);
    assert_ne!(first, second, "a second live contact gave equal bytes");
}
