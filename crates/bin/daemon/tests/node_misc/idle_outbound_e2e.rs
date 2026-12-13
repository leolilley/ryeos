//! A node with no configured peers reaches nothing beyond its own host at
//! boot or while idle.
//!
//! The daemon runs under `strace -f`, so every IPv4 and IPv6 destination of a
//! `connect`, `sendto`, `sendmsg` or `sendmmsg` made by the daemon or any of
//! its children is recorded, including a connection that opens and closes
//! between two looks. The destinations are compared with the allowed set the
//! core bundle ships. The test fails, and does not skip, when `strace` is
//! missing.
//!
//! The daemon is not put in a network namespace: making one that the daemon
//! accepts needs root, and under the CI runner's root the daemon's own
//! process-group handling ended the runner's job, so the trace alone is the
//! evidence.

use ryeosd::test_support as common;

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::launcher::{PREFIX_VARIABLE, SEPARATOR};
use serde::Deserialize;

const ALLOWED_ITEM: &str = "bundles/core/.ryeos/config/ryeos/core/idle-outbound-allowed.yaml";
const SYSCALLS: &[&str] = &["connect(", "sendto(", "sendmsg(", "sendmmsg("];
/// The address a planted connection tries; reserved for documentation, so it
/// is never a real host.
const PLANTED_ADDRESS: &str = "192.0.2.1";

#[derive(Deserialize)]
struct AllowedSet {
    idle_seconds: u64,
    allowed: Vec<Allowed>,
}

#[derive(Deserialize)]
struct Allowed {
    address: String,
    port: serde_yaml::Value,
    why: String,
}

impl Allowed {
    fn admits(&self, address: IpAddr, port: Option<u16>) -> bool {
        let (base, bits) = self
            .address
            .split_once('/')
            .expect("an allowed address is a CIDR block");
        let base: IpAddr = base.parse().expect("an allowed address parses");
        let bits: u32 = bits.parse().expect("an allowed prefix length parses");
        let inside = match (base, address) {
            (IpAddr::V4(base), IpAddr::V4(address)) => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(base) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(base), IpAddr::V6(address)) => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(base) & mask == u128::from(address) & mask
            }
            _ => false,
        };
        let port_ok = match &self.port {
            serde_yaml::Value::String(text) if text == "any" => true,
            serde_yaml::Value::Number(number) => {
                port.is_some_and(|port| number.as_u64() == Some(u64::from(port)))
            }
            _ => false,
        };
        inside && port_ok && !self.why.is_empty()
    }
}

/// One destination read from a trace line.
#[derive(Debug, PartialEq)]
struct Destination {
    address: IpAddr,
    port: Option<u16>,
}

/// The destinations the trace's network calls name, and the lines naming an
/// internet address that could not be read (those count as violations).
fn destinations(trace: &str) -> (Vec<Destination>, Vec<String>) {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for line in trace.lines() {
        if !SYSCALLS.iter().any(|call| line.contains(call)) || !line.contains("AF_INET") {
            continue;
        }
        let address = line
            .split_once("inet_addr(\"")
            .or_else(|| line.split_once("inet_pton(AF_INET6, \""))
            .and_then(|(_, rest)| rest.split_once('"'))
            .and_then(|(text, _)| text.parse::<IpAddr>().ok());
        let port = line
            .split_once("port=htons(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .and_then(|(text, _)| text.parse::<u16>().ok());
        match address {
            Some(address) => found.push(Destination { address, port }),
            None => unreadable.push(line.to_owned()),
        }
    }
    (found, unreadable)
}

fn violations(allowed: &AllowedSet, trace: &str) -> Vec<String> {
    let (found, unreadable) = destinations(trace);
    let mut out: Vec<String> = found
        .iter()
        .filter(|destination| {
            !allowed
                .allowed
                .iter()
                .any(|rule| rule.admits(destination.address, destination.port))
        })
        .map(|destination| format!("{}:{:?}", destination.address, destination.port))
        .collect();
    out.extend(unreadable);
    out.sort();
    out.dedup();
    out
}

fn allowed_set() -> AllowedSet {
    let path = common::workspace_root().join(ALLOWED_ITEM);
    let text = std::fs::read_to_string(&path).expect("read the shipped allowed set");
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_yaml::from_str(&body).expect("the shipped allowed set parses")
}

/// Start the daemon under strace, let it idle for the shipped window, and
/// return the trace.
async fn record(trace: &Path, plant: bool) -> String {
    let allowed = allowed_set();
    let mut prefix = vec![
        "strace",
        "-f",
        "-qq",
        "--kill-on-exit",
        "--seccomp-bpf",
        "-e",
        "trace=%network",
        "-o",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    prefix.push(trace.display().to_string());
    prefix.push("--".into());
    if plant {
        // A child of the traced command, started before the daemon, so the
        // trace shows that children are followed.
        prefix.extend([
            "sh".into(),
            "-c".into(),
            format!("(timeout 1 bash -c 'exec 3<>/dev/tcp/{PLANTED_ADDRESS}/9' 2>/dev/null || true); exec \"$0\" \"$@\""),
        ]);
    }
    // SAFETY: the test runs with one test thread and sets this before any
    // daemon starts.
    unsafe { std::env::set_var(PREFIX_VARIABLE, prefix.join(&SEPARATOR.to_string())) };
    let mut harness = DaemonHarness::start()
        .await
        .expect("the daemon starts under strace");
    tokio::time::sleep(Duration::from_secs(allowed.idle_seconds)).await;
    harness.kill_daemon().await.expect("stop the daemon");
    std::fs::read_to_string(trace).expect("read the strace output")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_peers_makes_no_outbound_connection_at_boot_or_idle() {
    let file = tempfile::NamedTempFile::new().expect("trace file");
    let trace = record(file.path(), false).await;
    let allowed = allowed_set();
    // The daemon makes no connection of its own, so the recording is shown
    // to work by the socket calls it does make.
    assert!(
        trace.contains("socket"),
        "the trace holds no socket call at all, so the recording is not working:\n{trace}"
    );
    let outside = violations(&allowed, &trace);
    assert!(
        outside.is_empty(),
        "the node reached destinations outside the allowed set: {outside:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_planted_in_a_child_of_the_traced_command_is_refused() {
    let file = tempfile::NamedTempFile::new().expect("trace file");
    let trace = record(file.path(), true).await;
    let outside = violations(&allowed_set(), &trace);
    assert!(
        outside
            .iter()
            .any(|entry| entry.starts_with(PLANTED_ADDRESS)),
        "the planted connection to {PLANTED_ADDRESS} was not found outside the allowed set: {outside:?}\n{trace}"
    );
}

#[test]
fn the_allowed_set_admits_loopback_and_nothing_else() {
    let allowed = allowed_set();
    let trace = "100 connect(3, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr(\"127.0.0.1\")}, 16) = 0\n\
        101 connect(4, {sa_family=AF_INET6, sin6_port=htons(443), sin6_addr=inet_pton(AF_INET6, \"::1\")}, 28) = 0\n\
        102 sendto(5, \"x\", 1, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"1.1.1.1\")}, 16) = 1\n\
        103 socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 6\n\
        104 connect(7, {sa_family=AF_UNIX, sun_path=\"/run/x\"}, 110) = 0\n\
        105 connect(8, {sa_family=AF_INET, sin_port=htons(80)}, 16) = -1 EINVAL\n";
    assert_eq!(
        violations(&allowed, trace),
        vec![
            "1.1.1.1:Some(53)".to_owned(),
            "105 connect(8, {sa_family=AF_INET, sin_port=htons(80)}, 16) = -1 EINVAL".to_owned(),
        ]
    );
}
