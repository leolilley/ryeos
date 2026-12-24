//! `ryeos init` on a real terminal ends on a card that waits for a key.
//!
//! The interactive flow's last screen offers `t` (open the terminal
//! interface) or Enter (return to the shell). Input typed for an earlier
//! screen, such as a held or repeated Enter or an Escape, must not dismiss
//! it before it has been seen. This runs `ryeos init` on an initialised root
//! under a pseudo-terminal, once on the first pass and again as a re-run, with
//! stray keys sent as the card draws: the card must still be there, and a key
//! typed after it has settled must end the run.

use ryeosd::test_support as common;

use std::ffi::OsStr;
use std::time::Duration;

use common::DaemonHarness;
use lillux::pty::{Terminal, TerminalChild};

const STEP: Duration = Duration::from_secs(30);
const CARD: &str = "open the workspace";

async fn initialised_stopped_node() -> DaemonHarness {
    let (mut harness, _fixture) = DaemonHarness::start_fast_core_only_prepared()
        .await
        .expect("start fast daemon");
    harness.stop_gracefully().await.expect("orderly stop");
    harness
}

fn start_init(harness: &DaemonHarness) -> TerminalChild {
    let app_root = harness.state_path.clone();
    let home = harness.user_space.path().to_owned();
    // The terminal starts the child with only these variables. A test build
    // accepts RYEOS_APP_ROOT only inside its temporary directory, so the child
    // is given this process's TMPDIR to judge the root against.
    let temp_dir = std::env::temp_dir();
    Terminal::open(32, 110)
        .expect("open a terminal")
        .spawn(
            &common::ryeos_binary(),
            &[
                OsStr::new("init"),
                OsStr::new("--app-root"),
                app_root.as_os_str(),
            ],
            &[
                ("PATH", OsStr::new("/usr/bin:/bin")),
                ("TERM", OsStr::new("xterm-256color")),
                ("HOME", home.as_os_str()),
                ("HOSTNAME", OsStr::new("testhost")),
                ("TMPDIR", temp_dir.as_os_str()),
                ("RYEOS_APP_ROOT", app_root.as_os_str()),
                ("RYEOSD_BIN", common::ryeosd_binary().as_os_str()),
            ],
        )
        .expect("run ryeos init on a terminal")
}

/// Walk the flow to its card: Enter through the identity screen, then, in a
/// build with provider setup, whatever it shows once the node it starts is up:
/// Escape (skip) at the provider list, or Enter at the notice that no setup
/// provider is installed. Starting that node takes a while on a loaded
/// machine and draws nothing new, so the bound here is the whole walk's.
fn reach_card(child: &mut TerminalChild) {
    // The root is already initialised, so init asks nothing first: an
    // existing node is never shown the first-run plan.
    assert!(
        child.read_until("Identity reveal", STEP).unwrap(),
        "no identity screen:\n{}",
        child.screen_text()
    );
    assert!(
        !child
            .screen_text()
            .contains("Initialize this node as planned?"),
        "an initialised node was shown the first-run plan:\n{}",
        child.screen_text()
    );
    child.forget_screen();
    child.send(b"\r").unwrap();
    // Stop polling the moment the card shows: the stray keys below must reach
    // the card as it draws, not seconds later.
    let deadline = std::time::Instant::now() + 6 * STEP;
    let (mut skipped_provider, mut passed_notice) = (false, false);
    loop {
        let _ = child.read_until("\u{0}never", Duration::from_millis(20));
        let screen = child.screen_text();
        if screen.contains(CARD) {
            break;
        }
        if !skipped_provider && screen.contains("Connect a model provider") {
            skipped_provider = true;
            child.forget_screen();
            child.send(b"\x1b").unwrap();
        } else if !passed_notice && screen.contains("No verified setup providers") {
            passed_notice = true;
            child.forget_screen();
            child.send(b"\r").unwrap();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no completion card:\n{screen}"
        );
    }
}

fn assert_card_holds_then_ends(child: &mut TerminalChild, attempt: &str) {
    // Keys typed for an earlier screen, arriving as the card draws.
    child.send(b"\r\x1b\r").unwrap();
    let ended = child.wait_exit(Duration::from_millis(1500)).unwrap();
    assert!(
        ended.is_none(),
        "the {attempt} card was dismissed by input typed as it drew ({ended:?}):\n{}",
        child.screen_text()
    );
    // A key after it has settled returns to the shell.
    child.send(b"\r").unwrap();
    let status = child
        .wait_exit(STEP)
        .unwrap()
        .unwrap_or_else(|| panic!("the {attempt} card ignored Enter:\n{}", child.screen_text()));
    assert!(
        status.success(),
        "the {attempt} init ended with {status}:\n{}",
        child.screen_text()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_completion_card_waits_for_a_key_on_a_first_pass_and_on_a_re_run() {
    let harness = initialised_stopped_node().await;
    for attempt in ["first", "re-run"] {
        let mut child = start_init(&harness);
        reach_card(&mut child);
        assert_card_holds_then_ends(&mut child, attempt);
    }
    // A build with provider setup leaves the node init started running.
    let stop = tokio::process::Command::new(common::ryeos_binary())
        .args(["stop", "--app-root"])
        .arg(&harness.state_path)
        .env("RYEOS_APP_ROOT", &harness.state_path)
        .env("HOME", harness.user_space.path())
        .output()
        .await
        .expect("run ryeos stop");
    assert!(
        stop.status.success(),
        "stop the node init started: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
}
