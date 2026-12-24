//! `ryeos init` on a real terminal, on a root with no node, shows the
//! first-run plan and asks before it writes anything. Enter is no: the run
//! ends saying nothing was written, and the root holds no node. `y` goes on:
//! the welcome screens follow, the node is made and its identity is shown
//! (the screens after that are `init_card_pty_e2e`'s).

use ryeosd::test_support as common;

use std::ffi::OsStr;
use std::time::Duration;

use lillux::pty::{Terminal, TerminalChild};

const STEP: Duration = Duration::from_secs(60);

/// `ryeos init` on a terminal for the root `app_root` of `space`, stopped at
/// its first-run prompt with the plan on screen.
fn init_at_its_prompt(space: &std::path::Path, app_root: &std::path::Path) -> TerminalChild {
    let home = space.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let bundles = common::workspace_root().join("bundles");
    let trust = common::workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml");
    let digest = format!("sha256:{}", "a".repeat(64));
    let temp_dir = std::env::temp_dir();
    let args = [
        OsStr::new("init"),
        OsStr::new("--app-root"),
        app_root.as_os_str(),
        OsStr::new("--source"),
        bundles.as_os_str(),
        OsStr::new("--node-profile"),
        OsStr::new("core"),
        OsStr::new("--host-class"),
        OsStr::new("local"),
        OsStr::new("--trust-file"),
        trust.as_os_str(),
        OsStr::new("--substrate-image-digest"),
        OsStr::new(&digest),
        OsStr::new("--substrate-protocol"),
        OsStr::new("1"),
    ];
    let mut child = Terminal::open(40, 120)
        .expect("open a terminal")
        .spawn(
            &common::ryeos_binary(),
            &args,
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
        .expect("run ryeos init on a terminal");
    assert!(
        child
            .read_until("Initialize this node as planned?", STEP)
            .unwrap(),
        "no first-run plan prompt:\n{}",
        child.screen_text()
    );
    let plan = child.screen_text();
    for shown in ["core", "local"] {
        assert!(plan.contains(shown), "the plan names {shown}:\n{plan}");
    }
    assert!(
        !app_root.join(".ryeos").exists(),
        "nothing is written before the answer"
    );
    child
}

#[test]
fn a_first_init_on_a_terminal_shows_its_plan_and_enter_writes_nothing() {
    let space = tempfile::tempdir().expect("a temporary space");
    let app_root = space.path().join("app");
    let mut child = init_at_its_prompt(space.path(), &app_root);
    child.send(b"\r").unwrap();
    assert!(
        child.read_until("Nothing was written", STEP).unwrap(),
        "Enter did not decline:\n{}",
        child.screen_text()
    );
    let status = child
        .wait_exit(STEP)
        .unwrap()
        .unwrap_or_else(|| panic!("init did not end:\n{}", child.screen_text()));
    assert!(status.success(), "a declined plan ends cleanly: {status}");
    assert!(
        !app_root.join(".ryeos").exists(),
        "a declined first init writes no node"
    );
}

#[test]
fn a_first_init_on_a_terminal_answered_yes_makes_the_node() {
    let space = tempfile::tempdir().expect("a temporary space");
    let app_root = space.path().join("app");
    let mut child = init_at_its_prompt(space.path(), &app_root);
    child.forget_screen();
    child.send(b"y\r").unwrap();
    // The flow goes on past the plan: through its welcome screens, taking
    // each default and confirming the identities, until the node is made and
    // its identity is shown.
    let deadline = std::time::Instant::now() + 6 * STEP;
    loop {
        let _ = child.read_until("\u{0}never", Duration::from_millis(200));
        let screen = child.screen_text();
        assert!(
            !screen.contains("Nothing was written"),
            "y was taken as no:\n{screen}"
        );
        if screen.contains("Identity reveal") {
            break;
        }
        if screen.contains("y confirm") {
            child.forget_screen();
            child.send(b"y").unwrap();
        } else if screen.contains("enter continue") || screen.contains("enter accept") {
            child.forget_screen();
            child.send(b"\r").unwrap();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "y did not go on to initialise:\n{screen}\n{:?}",
            walk(&app_root)
        );
    }
    assert!(
        app_root.join(".ryeos").is_dir(),
        "the node is made once the plan is confirmed: {:?}",
        walk(&app_root)
    );
}

fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() && found.len() < 40 {
                todo.push(path.clone());
            }
            found.push(path);
        }
    }
    found
}
