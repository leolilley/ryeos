//! A node with no configured peers reaches nothing beyond its own host at
//! boot or while idle.
//!
//! Limit: the log is matched on the account's uid, so packets sent by a
//! process the daemon runs under another uid are not recorded.
//!
//! The test makes a throwaway account, adds a kernel packet-log rule that
//! logs every packet that account sends (IPv4 and IPv6, every protocol, from
//! the first packet), and runs the daemon and the test's own harness as that
//! account. The kernel log is read afterwards and every destination is
//! compared with the allowed set the core bundle ships. A packet is logged
//! when it is sent, so a connection that opens and closes between two looks
//! is still seen, and DNS is seen. The account, the rule and the permission
//! changes are removed on every exit, including a failed one. The test fails,
//! and does not skip, when the runner cannot make the account or the rule.
//!
//! The account is only a test fixture: nothing in the shipped daemon runs as
//! it or knows of it.

use ryeosd::test_support as common;

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

use common::DaemonHarness;
use common::launcher::{PREFIX_VARIABLE, SEPARATOR};
use serde::Deserialize;

const ALLOWED_ITEM: &str = "bundles/core/.ryeos/config/ryeos/core/idle-outbound-allowed.yaml";
const INNER: &str = "RYEOS_IDLE_OUTBOUND_INNER";
const PLANT: &str = "RYEOS_IDLE_OUTBOUND_PLANT";
/// The address a planted connection tries when the host has no address of
/// its own; reserved for documentation, so it
/// is never a real host.
const PLANTED_FALLBACK: &str = "192.0.2.1";

/// The address a planted connection goes to: the host's own first address.
/// A packet to it leaves the account's process (and is logged) whatever the
/// host's routes are, and it is not loopback, so the allowed set refuses it.
fn planted_address() -> String {
    Command::new("hostname")
        .arg("-I")
        .output()
        .ok()
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .find(|word| word.parse::<std::net::Ipv4Addr>().is_ok())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| PLANTED_FALLBACK.to_owned())
}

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

/// One destination read from a kernel log line.
#[derive(Debug, PartialEq)]
struct Destination {
    address: IpAddr,
    port: Option<u16>,
}

/// The destinations the log lines carrying `tag` name, and those lines that
/// carry no readable destination (a violation: something was sent that the
/// test cannot place).
fn destinations(log: &str, tag: &str) -> (Vec<Destination>, Vec<String>) {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for line in log.lines().filter(|line| line.contains(tag)) {
        let field = |name: &str| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix(name))
        };
        match field("DST=").and_then(|text| text.parse::<IpAddr>().ok()) {
            Some(address) => found.push(Destination {
                address,
                port: field("DPT=").and_then(|text| text.parse().ok()),
            }),
            None => unreadable.push(line.to_owned()),
        }
    }
    (found, unreadable)
}

fn violations(allowed: &AllowedSet, log: &str, tag: &str) -> Vec<String> {
    let (found, unreadable) = destinations(log, tag);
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

fn sudo(arguments: &[&str]) -> Output {
    Command::new("sudo")
        .arg("-n")
        .args(arguments)
        .output()
        .expect("run sudo; the runner needs passwordless sudo")
}

fn sudo_ok(arguments: &[&str]) -> String {
    let output = sudo(arguments);
    assert!(
        output.status.success(),
        "`sudo {}` failed: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The throwaway account, its packet-log rule and the directory permissions
/// it needed. Dropping it removes all of them, on a pass and on a failure.
struct Fixture {
    account: String,
    table: String,
    tag: String,
    scratch: PathBuf,
    opened: Vec<(PathBuf, String)>,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let unique = format!("{}{}", label, std::process::id());
        let account = format!("ryeosidle{unique}");
        let mut fixture = Self {
            table: format!("ryeosidle_{unique}"),
            tag: format!("RYEOSIDLE{unique}:"),
            // Under the test temporary directory: the node refuses an app root
            // that is not on a volume it can call durable.
            scratch: std::env::temp_dir().join(&account),
            account,
            opened: Vec::new(),
        };
        sudo_ok(&[
            "useradd",
            "-M",
            "-r",
            "-s",
            "/usr/sbin/nologin",
            &fixture.account,
        ]);
        let uid = sudo_ok(&["id", "-u", &fixture.account]).trim().to_owned();
        sudo_ok(&["nft", "add", "table", "inet", &fixture.table]);
        sudo_ok(&[
            "nft",
            "add",
            "chain",
            "inet",
            &fixture.table,
            "out",
            "{ type filter hook output priority 0; policy accept; }",
        ]);
        // The prefix is passed with its quotes: nft reads the arguments as
        // one rule text, with no shell in between.
        let prefix = format!("\"{}\"", fixture.tag);
        // One rule counts every packet the account sends, so the test can
        // show the recording saw traffic. The log rules skip only the
        // destinations the allowed set admits on every port, so the kernel
        // log's ring buffer holds the packets that matter rather than the
        // daemon's loopback chatter; a destination admitted on one port only
        // is still logged and judged by the test.
        let rule = |extra: &[&str]| {
            let mut arguments = vec![
                "nft",
                "add",
                "rule",
                "inet",
                fixture.table.as_str(),
                "out",
                "meta",
                "skuid",
                uid.as_str(),
            ];
            arguments.extend_from_slice(extra);
            sudo_ok(&arguments);
        };
        rule(&["counter"]);
        let open: Vec<String> = allowed_set()
            .allowed
            .iter()
            .filter(|entry| matches!(&entry.port, serde_yaml::Value::String(text) if text == "any"))
            .map(|entry| entry.address.clone())
            .collect();
        for (family, field) in [("ip", "ip daddr"), ("ip6", "ip6 daddr")] {
            let blocks: Vec<&str> = open
                .iter()
                .map(String::as_str)
                .filter(|block| block.contains(':') == (family == "ip6"))
                .collect();
            let list = blocks.join(", ");
            let mut extra: Vec<&str> = Vec::new();
            if blocks.is_empty() {
                extra.extend([
                    "meta",
                    "nfproto",
                    if family == "ip" { "ipv4" } else { "ipv6" },
                ]);
            } else {
                extra.extend(field.split(' '));
                extra.extend(["!=", "{", &list, "}"]);
            }
            extra.extend(["log", "prefix", &prefix]);
            rule(&extra);
        }
        std::fs::create_dir_all(&fixture.scratch).ok();
        sudo_ok(&["chown", &fixture.account, fixture.scratch.to_str().unwrap()]);
        // The account must be able to reach the test binary, the daemon and
        // the sources: open each directory above them that is closed to it.
        let exe = std::env::current_exe().expect("test executable");
        for start in [
            exe.as_path(),
            common::workspace_root().as_path(),
            fixture.scratch.as_path(),
        ] {
            for directory in start.ancestors().skip(1) {
                let mode = sudo_ok(&["stat", "-c", "%a", directory.to_str().unwrap()])
                    .trim()
                    .to_owned();
                let others: u32 = mode.chars().last().unwrap().to_digit(8).unwrap();
                if others & 1 == 0 && !fixture.opened.iter().any(|(path, _)| path == directory) {
                    sudo_ok(&["chmod", "o+x", directory.to_str().unwrap()]);
                    fixture.opened.push((directory.to_path_buf(), mode));
                }
            }
        }
        fixture
    }

    fn kernel_log(&self) -> String {
        sudo_ok(&["dmesg"])
    }

    /// How many packets the account sent, from the counting rule.
    fn packets_sent(&self) -> u64 {
        let listing = sudo_ok(&["nft", "list", "table", "inet", &self.table]);
        listing
            .split("counter packets ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|count| count.parse().ok())
            .unwrap_or(0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = sudo(&["nft", "delete", "table", "inet", &self.table]);
        for (directory, mode) in self.opened.iter().rev() {
            let _ = sudo(&["chmod", mode, directory.to_str().unwrap()]);
        }
        let _ = sudo(&["rm", "-rf", self.scratch.to_str().unwrap()]);
        let _ = sudo(&["userdel", &self.account]);
    }
}

/// The nft table and the account still exist, which a finished test must
/// have removed.
fn left_behind(fixture_names: (&str, &str)) -> bool {
    let table = sudo(&["nft", "list", "table", "inet", fixture_names.0]);
    let account = Command::new("id").arg(fixture_names.1).output().unwrap();
    table.status.success() || account.status.success()
}

/// Run this test again as the throwaway account with the packet log on, then
/// return the kernel log's lines.
fn run_as_account(
    function: &str,
    plant: Option<&str>,
    fail_on_purpose: bool,
) -> (Fixture, String, bool) {
    let fixture = Fixture::new(if plant.is_some() { "p" } else { "h" });
    let exe = std::env::current_exe().expect("test executable");
    let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    // `sudo -E` is refused on the runner, so the environment is passed on
    // explicitly through `env`.
    let mut command = Command::new("sudo");
    command.args(["-n", "-u", &fixture.account, "env"]);
    for (name, value) in std::env::vars() {
        if !matches!(
            name.as_str(),
            "TMPDIR" | "SUDO_USER" | "RYEOSD_TEST_STDERR_DIR"
        ) {
            command.arg(format!("{name}={value}"));
        }
    }
    command
        .arg(format!("TMPDIR={}", fixture.scratch.display()))
        // The gate points daemon logs at a directory the account cannot
        // write, so they go to the scratch directory instead.
        .arg(format!(
            "RYEOSD_TEST_STDERR_DIR={}",
            fixture.scratch.display()
        ))
        .arg(format!("{INNER}=1"));
    if let Some(address) = plant {
        command.arg(format!("{PLANT}={address}"));
    }
    if fail_on_purpose {
        command.arg("RYEOS_IDLE_OUTBOUND_FAIL=1");
    }
    command.arg(&exe).args([
        "--exact",
        &format!("{module}::{function}"),
        "--nocapture",
        "--test-threads=1",
    ]);
    let output = command.output().expect("run the test as the account");
    if !output.status.success() && !fail_on_purpose {
        panic!(
            "the run as the throwaway account failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let log = fixture.kernel_log();
    (fixture, log, output.status.success())
}

/// In the account's process: start the daemon, let it idle for the shipped
/// window, and stop it.
async fn boot_and_idle(plant: Option<String>) {
    let allowed = allowed_set();
    if let Some(address) = &plant {
        // A child started before the daemon, in the same process tree and
        // as the same account, opens a connection to a documentation address.
        let prefix = [
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "(timeout 1 bash -c 'exec 3<>/dev/tcp/{address}/9' >\"$TMPDIR/plant.log\" 2>&1; echo status=$? >>\"$TMPDIR/plant.log\"); exec \"$0\" \"$@\""
            ),
        ];
        // SAFETY: one test thread runs, and this is set before any daemon starts.
        unsafe { std::env::set_var(PREFIX_VARIABLE, prefix.join(&SEPARATOR.to_string())) };
    }
    let mut harness = DaemonHarness::start().await.expect("the daemon starts");
    tokio::time::sleep(Duration::from_secs(allowed.idle_seconds)).await;
    harness.kill_daemon().await.expect("stop the daemon");
    assert!(
        std::env::var_os("RYEOS_IDLE_OUTBOUND_FAIL").is_none(),
        "failing on purpose, to show the account and rule are removed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_no_peers_makes_no_outbound_connection_at_boot_or_idle() {
    if std::env::var_os(INNER).is_some() {
        boot_and_idle(None).await;
        return;
    }
    let (fixture, log, _) = run_as_account(
        "a_node_with_no_peers_makes_no_outbound_connection_at_boot_or_idle",
        None,
        false,
    );
    assert!(
        fixture.packets_sent() > 0,
        "the account's packet counter is zero, so the recording is not working"
    );
    let outside = violations(&allowed_set(), &log, &fixture.tag);
    assert!(
        outside.is_empty(),
        "the node reached destinations outside the allowed set: {outside:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_planted_in_the_daemons_process_tree_is_refused() {
    if std::env::var_os(INNER).is_some() {
        boot_and_idle(std::env::var(PLANT).ok()).await;
        return;
    }
    let address = planted_address();
    let (fixture, log, _) = run_as_account(
        "a_connection_planted_in_the_daemons_process_tree_is_refused",
        Some(&address),
        false,
    );
    let outside = violations(&allowed_set(), &log, &fixture.tag);
    assert!(
        outside.iter().any(|entry| entry.starts_with(&address)),
        "the planted connection to {address} was not found outside the allowed set: {outside:?}; \
         the kernel log is {} bytes and holds {} lines tagged for this run; the planted command said: {:?}",
        log.len(),
        log.lines()
            .filter(|line| line.contains(&fixture.tag))
            .count(),
        std::fs::read_to_string(fixture.scratch.join("plant.log")).unwrap_or_default()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_run_removes_its_account_and_packet_rule() {
    if std::env::var_os(INNER).is_some() {
        boot_and_idle(None).await;
        return;
    }
    let (fixture, _, passed) = run_as_account(
        "a_failed_run_removes_its_account_and_packet_rule",
        None,
        true,
    );
    assert!(!passed, "the run was meant to fail");
    let names = (fixture.table.clone(), fixture.account.clone());
    drop(fixture);
    assert!(
        !left_behind((&names.0, &names.1)),
        "a failed run left its packet rule or account behind"
    );
}

#[test]
fn the_allowed_set_admits_loopback_and_nothing_else() {
    let allowed = allowed_set();
    let log = "[1] TAGX: IN= OUT=lo SRC=127.0.0.1 DST=127.0.0.1 PROTO=TCP SPT=40000 DPT=8080\n\
        [2] TAGX: IN= OUT=lo SRC=::1 DST=::1 PROTO=TCP SPT=40001 DPT=443\n\
        [3] TAGX: IN= OUT=eth0 SRC=10.0.0.4 DST=1.1.1.1 PROTO=UDP SPT=5000 DPT=53\n\
        [4] OTHER: IN= OUT=eth0 SRC=10.0.0.4 DST=8.8.8.8 PROTO=UDP SPT=5000 DPT=53\n\
        [5] TAGX: IN= OUT=eth0 PROTO=UDP\n";
    assert_eq!(
        violations(&allowed, log, "TAGX:"),
        vec![
            "1.1.1.1:Some(53)".to_owned(),
            "[5] TAGX: IN= OUT=eth0 PROTO=UDP".to_owned(),
        ]
    );
}
