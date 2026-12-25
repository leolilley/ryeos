//! `ryeos --help` lists the same lifecycle verbs as before they moved from
//! the CLI's table into command items, and help's own three words stay
//! help's, dispatching nothing.

use super::*;

/// The shipped package: the repository's bundle tree, laid out as an install.
fn shipped_help() -> crate::help_source::HelpCommands {
    let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap()
        .join("bundles");
    crate::help_source::load_help_commands_from_share(&bundles)
}

/// The verb names of the fixture this build lists.
fn fixture_names() -> Vec<String> {
    include_str!("help_names_fixture.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| match line.split_once(" [") {
            Some((name, feature)) => {
                let feature = feature.trim_end_matches(']');
                (feature == "model-provider-setup" && cfg!(feature = "model-provider-setup"))
                    .then(|| name.to_owned())
            }
            None => Some(line.to_owned()),
        })
        .collect()
}

fn listed(document: &crate::tty::Document, section: &str) -> Vec<String> {
    document
        .sections
        .iter()
        .filter(|candidate| candidate.heading.as_deref() == Some(section))
        .flat_map(|candidate| candidate.rows.iter())
        .filter_map(|row| row.key.clone())
        .collect()
}

#[test]
fn quick_help_lists_every_lifecycle_verb_it_listed_before_the_move() {
    let help = shipped_help();
    assert!(
        help.refused.is_empty(),
        "shipped items refused: {:?}",
        help.refused
    );
    let document = build_quick_help(&help);
    let lifecycle = listed(&document, "lifecycle");
    let missing: Vec<_> = fixture_names()
        .into_iter()
        .filter(|name| !lifecycle.contains(name))
        .collect();
    assert!(missing.is_empty(), "no longer listed: {missing:?}");
}

#[test]
fn helps_own_words_stay_fixed_rows_with_a_package_that_does_not_verify() {
    let usage = |help: &crate::help_source::HelpCommands| listed(&build_quick_help(help), "usage");
    let words = ["ryeos help", "ryeos commands"];
    let installed = usage(&shipped_help());
    let unverified = usage(&crate::help_source::HelpCommands {
        commands: Vec::new(),
        refused: vec![crate::help_source::RefusedCommand {
            name: "node-status".to_owned(),
            tokens: vec![vec!["node".to_owned(), "status".to_owned()]],
            reason: "signature does not verify".to_owned(),
            resolves_from_package: true,
            duplicate_of: Vec::new(),
        }],
        source: crate::help_source::HelpSource::BuiltinOnly,
    });
    for word in words {
        assert!(installed.iter().any(|row| row == word), "{installed:?}");
        assert!(unverified.iter().any(|row| row == word), "{unverified:?}");
    }
    // The refused verb is named with its typed reason.
    let document = build_quick_help(&crate::help_source::HelpCommands {
        commands: Vec::new(),
        refused: vec![crate::help_source::RefusedCommand {
            name: "node-status".to_owned(),
            tokens: vec![vec!["node".to_owned(), "status".to_owned()]],
            reason: "signature does not verify".to_owned(),
            resolves_from_package: true,
            duplicate_of: Vec::new(),
        }],
        source: crate::help_source::HelpSource::BuiltinOnly,
    });
    let refused = document
        .sections
        .iter()
        .find(|section| section.heading.as_deref() == Some("refused items"))
        .expect("a refused section");
    assert!(
        refused
            .rows
            .iter()
            .any(|row| row.key.as_deref() == Some("node-status")
                && row.value.contains("command_item_unverified")),
        "{refused:?}"
    );
}

/// `help`, `help --all` and `commands` name no item and no lifecycle verb:
/// nothing in the shipped package answers to them, and they are not in the
/// lifecycle list.
#[test]
fn helps_own_words_dispatch_nothing_but_help() {
    let help = shipped_help();
    let lifecycle = listed(&build_quick_help(&help), "lifecycle");
    for words in [&["help"][..], &["help", "--all"], &["commands"]] {
        let joined = words.join(" ");
        assert!(!lifecycle.contains(&joined), "{joined} is listed as a verb");
        assert!(
            !help.commands.iter().any(|command| command
                .tokens
                .iter()
                .map(String::as_str)
                .eq(words.iter().copied())),
            "an item answers to {joined}"
        );
    }
}

/// With no install, both help screens list every lifecycle command this
/// binary runs itself, so a built-in verb is never left off the listing.
#[test]
fn both_help_screens_list_every_built_in_lifecycle_command_without_an_install() {
    let help = crate::help_source::HelpCommands::builtin_only();
    let (top, _) = build_top_level_help(&help, None);
    let quick = build_quick_help(&help);
    for document in [&top, &quick] {
        let lifecycle = listed(document, "lifecycle");
        for descriptor in crate::lifecycle_commands::local_command_descriptors() {
            let name = descriptor.tokens.join(" ");
            if matches!(name.as_str(), "help" | "help --all" | "commands") {
                continue;
            }
            assert_eq!(
                lifecycle.iter().filter(|key| **key == name).count(),
                1,
                "{name} is listed once: {lifecycle:?}"
            );
        }
    }
    assert!(listed(&top, "lifecycle").contains(&"node host retire".to_owned()));
}
