//! Help for the commands that resolve from the installed package comes from
//! their verified items: the listing, `ryeos --help`, and `<command> --help`.

use std::path::{Path, PathBuf};

use super::*;
use lillux::crypto::Ed25519SigningKey;

fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

fn trust_text(key: &Ed25519SigningKey) -> String {
    let verifying = key.public_key();
    ryeos_engine::trust::PublisherTrustDoc {
        public_key: format!(
            "ed25519:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                verifying.raw_bytes()
            )
        ),
        fingerprint: ryeos_engine::trust::compute_fingerprint(&verifying),
        owner: "test-publisher".to_string(),
    }
    .to_toml()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn shipped_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/core/.ryeos/node/commands")
}

/// A shipped item's body, without its signature line.
fn shipped_body(file: &str) -> String {
    let text = std::fs::read_to_string(shipped_dir().join(file)).unwrap();
    text.lines()
        .filter(|line| !line.starts_with("# ryeos:signed:"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

const LIFECYCLE_ITEMS: [&str; 4] = [
    "init.yaml",
    "start.yaml",
    "stop.yaml",
    "node-host-setup.yaml",
];

/// An install whose publisher signs `items` (file name, body); items in
/// `foreign` are signed by another key.
fn install(items: &[(&str, String)], foreign: &[(&str, String)]) -> tempfile::TempDir {
    let share = tempfile::tempdir().unwrap();
    write(
        &share.path().join(".ryeos/PUBLISHER_TRUST.toml"),
        &trust_text(&key(21)),
    );
    let commands = share.path().join("core/.ryeos/node/commands");
    for (name, body) in items {
        write(
            &commands.join(name),
            &lillux::signature::sign_content(body, &key(21), "#", None),
        );
    }
    for (name, body) in foreign {
        write(
            &commands.join(name),
            &lillux::signature::sign_content(body, &key(22), "#", None),
        );
    }
    share
}

fn shipped_install() -> tempfile::TempDir {
    install(
        &LIFECYCLE_ITEMS
            .map(|file| (file, shipped_body(file)))
            .into_iter()
            .collect::<Vec<_>>(),
        &[],
    )
}

fn tokens(words: &str) -> Vec<String> {
    words.split(' ').map(str::to_owned).collect()
}

fn rendered(document: &crate::tty::Document) -> String {
    format!("{document:?}")
}

fn section<'a>(document: &'a crate::tty::Document, heading: &str) -> &'a crate::tty::Section {
    document
        .sections
        .iter()
        .find(|section| section.heading.as_deref() == Some(heading))
        .unwrap_or_else(|| panic!("no {heading} section in {document:?}"))
}

fn keys(section: &crate::tty::Section) -> Vec<String> {
    section
        .rows
        .iter()
        .filter_map(|row| row.key.clone())
        .collect()
}

#[test]
fn the_listing_quick_help_and_command_help_show_the_shipped_items() {
    let share = shipped_install();
    let help = crate::help_source::load_help_commands_from_share(share.path());
    let (top, _) = build_top_level_help(&help, None);
    let quick = build_quick_help(&help);
    for document in [&top, &quick] {
        let lifecycle = keys(section(document, "lifecycle"));
        for command in ["init", "start", "stop", "node host setup"] {
            assert_eq!(
                lifecycle.iter().filter(|key| *key == command).count(),
                1,
                "{command} is listed once in lifecycle: {lifecycle:?}"
            );
        }
        assert!(
            !rendered(document).contains("Bootstrap local node state"),
            "the old hand-kept text is gone"
        );
    }
    for other in top
        .sections
        .iter()
        .filter(|section| section.heading.as_deref() != Some("lifecycle"))
    {
        assert!(
            !keys(other).iter().any(|key| key == "init" || key == "stop"),
            "the items are not listed again under {:?}",
            other.heading
        );
    }

    for file in LIFECYCLE_ITEMS {
        let item: ryeos_runtime::CommandDef = serde_yaml::from_str(&shipped_body(file)).unwrap();
        let item_help = item.help.as_ref().unwrap();
        let document = build_command_help(&item.tokens, &help, None);
        let usage = section(&document, "usage");
        assert_eq!(
            Some(usage.rows[0].value.as_str()),
            item_help.usage.as_deref(),
            "{file}: usage is the item's"
        );
        let flags = keys(section(&document, "options"));
        let listed = item_help
            .options
            .iter()
            .map(|option| option.flag.clone())
            .collect::<Vec<_>>();
        assert_eq!(flags, listed, "{file}: options are the item's");
    }
}

#[test]
fn a_changed_init_item_changes_the_help() {
    let body = shipped_body("init.yaml")
        .replace(
            "description: Initialize ryeos with an interactive first-contact ceremony",
            "description: Planted init text",
        )
        .replace("    - flag: --holder\n", "    - flag: --planted-flag\n");
    let share = install(&[("init.yaml", body)], &[]);
    let help = crate::help_source::load_help_commands_from_share(share.path());
    let document = build_command_help(&tokens("init"), &help, None);
    let text = rendered(&document);
    assert!(text.contains("Planted init text"), "{text}");
    assert!(text.contains("--planted-flag"), "{text}");
    assert!(!text.contains("--holder"), "{text}");
    let (top, _) = build_top_level_help(&help, None);
    assert!(rendered(&top).contains("Planted init text"));
}

#[test]
fn with_no_install_the_four_are_absent_and_the_note_says_why() {
    let help = crate::help_source::load_help_commands_from_share(Path::new("/nonexistent-share"));
    assert_eq!(help.source, crate::help_source::HelpSource::BuiltinOnly);
    assert!(crate::help_source::NO_INSTALL_NOTE.contains("init, start, stop and node host setup"));
    let (top, _) = build_top_level_help(&help, None);
    let quick = build_quick_help(&help);
    for document in [&top, &quick] {
        let lifecycle = keys(section(document, "lifecycle"));
        for command in ["init", "start", "stop", "node host setup"] {
            assert!(
                !lifecycle.iter().any(|key| key == command),
                "{command} listed with no install"
            );
        }
        assert!(
            document
                .hints
                .iter()
                .any(|hint| hint.0 == crate::help_source::NO_INSTALL_NOTE),
            "{document:?}"
        );
    }
    let init = build_command_help(&tokens("init"), &help, None);
    assert!(rendered(&init).contains(crate::help_source::NO_INSTALL_NOTE));
    assert!(!rendered(&init).contains("--node-profile"));
}

#[test]
fn a_refused_item_is_one_line_with_its_code_and_none_of_its_text() {
    let unverified = shipped_body("stop.yaml").replace(
        "description: Gracefully stop the local node runtime",
        "description: Foreign stop text",
    );
    let share = install(
        &[("init.yaml", shipped_body("init.yaml"))],
        &[("stop.yaml", unverified)],
    );
    let help = crate::help_source::load_help_commands_from_share(share.path());
    assert_eq!(help.refused.len(), 1);
    let (top, _) = build_top_level_help(&help, None);
    let quick = build_quick_help(&help);
    for document in [&top, &quick] {
        let refused = section(document, "refused items");
        assert_eq!(refused.rows.len(), 1);
        assert_eq!(refused.rows[0].value, "refused: command_item_unverified");
        assert!(!rendered(document).contains("Foreign stop text"));
        assert!(
            !keys(section(document, "lifecycle"))
                .iter()
                .any(|key| key == "stop")
        );
    }
    let stop = build_command_help(&tokens("stop"), &help, None);
    let text = rendered(&stop);
    assert!(text.contains("command_item_unverified"), "{text}");
    assert!(
        !text.contains("Foreign stop text") && !text.contains("--timeout-secs"),
        "{text}"
    );
}

#[test]
fn a_duplicate_name_is_listed_by_its_refusal_only() {
    let share = install(&[("stop.yaml", shipped_body("stop.yaml"))], &[]);
    write(
        &share.path().join("zzz/.ryeos/node/commands/stop.yaml"),
        &lillux::signature::sign_content(
            &shipped_body("stop.yaml").replace("tokens: [stop]", "tokens: [halt]"),
            &key(21),
            "#",
            None,
        ),
    );
    let help = crate::help_source::load_help_commands_from_share(share.path());
    let (top, _) = build_top_level_help(&help, None);
    let refused = section(&top, "refused items");
    assert_eq!(refused.rows.len(), 2, "{refused:?}");
    assert!(
        refused
            .rows
            .iter()
            .all(|row| row.value == "refused: command_item_name_duplicate")
    );
    for spelling in ["stop", "halt"] {
        let text = rendered(&build_command_help(&tokens(spelling), &help, None));
        assert!(
            text.contains("command_item_name_duplicate"),
            "{spelling}: {text}"
        );
        assert!(!text.contains("--timeout-secs"), "{spelling}: {text}");
    }
}

#[test]
fn the_package_handlers_render_the_item_for_help_and_never_run() {
    let item: ryeos_runtime::CommandDef = serde_yaml::from_str(&shipped_body("stop.yaml")).unwrap();
    let document = item_help(&item);
    assert_eq!(document.title.as_deref(), Some("ryeos stop"));
    assert_eq!(
        keys(section(&document, "options")),
        ["--timeout-secs", "--force", "--app-root"]
    );
}
