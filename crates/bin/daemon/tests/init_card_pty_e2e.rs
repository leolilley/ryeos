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
const CARD: &str = "t open RyeOS TUI";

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
                ("RYEOS_APP_ROOT", app_root.as_os_str()),
                ("RYEOSD_BIN", common::ryeosd_binary().as_os_str()),
            ],
        )
        .expect("run ryeos init on a terminal")
}

/// Walk the flow to its card: Enter through the identity screen, and Escape
/// (skip) through a provider screen when this build has one.
fn reach_card(child: &mut TerminalChild) {
    assert!(
        child.read_until("Identity reveal", STEP).unwrap(),
        "no identity screen:\n{}",
        child.screen_text()
    );
    child.forget_screen();
    child.send(b"\r").unwrap();
    // The next screen is the provider list in a build with provider setup,
    // else the card itself.
    let provider = child.read_until("Connect a model provider", Duration::from_secs(10));
    if provider.unwrap_or(false) {
        child.forget_screen();
        child.send(b"\x1b").unwrap();
    }
    assert!(
        child.read_until(CARD, STEP).unwrap(),
        "no completion card:\n{}",
        child.screen_text()
    );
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
}
