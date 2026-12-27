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

/// `help` and `commands` are items of the shipped package, and
/// each word list reaches its own screen.
#[test]
fn helps_own_words_are_shipped_items() {
    use crate::help_screens::{Form, form_for};
    let help = shipped_help();
    for (words, form) in [(&["help"][..], Form::Help), (&["commands"], Form::Commands)] {
        assert!(
            help.commands.iter().any(|command| command
                .tokens
                .iter()
                .map(String::as_str)
                .eq(words.iter().copied())),
            "no shipped item answers to {words:?}"
        );
        if words == ["help"] {
            let all = ["help".to_owned(), "--all".to_owned()];
            assert_eq!(form_for(&all, &help), Some(Form::Help));
        }
        let rest: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        assert_eq!(form_for(&rest, &help), Some(form), "{words:?}");
    }
}

/// An install that cannot supply the items still answers the same words, and
/// names the fault and the next step.
#[test]
fn help_answers_when_the_package_cannot_be_read() {
    use crate::help_screens::{Form, form_for};
    let help = crate::help_source::HelpCommands {
        commands: Vec::new(),
        refused: Vec::new(),
        source: crate::help_source::HelpSource::Unreadable {
            share: std::path::PathBuf::from("share/ryeos"),
            fault: "planted fault".into(),
        },
    };
    for (words, form) in [(&["help"][..], Form::Help), (&["commands"], Form::Commands)] {
        let rest: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        assert_eq!(form_for(&rest, &help), Some(form), "{words:?}");
    }
    let document = build_quick_help(&help);
    assert!(
        document
            .hints
            .iter()
            .any(|hint| hint.0.contains("planted fault") && hint.0.contains("Reinstall")),
        "{:?}",
        document.hints
    );
}

/// An installed, readable package with no help item gives help no words: the
/// verb is refused like any the package lacks, and no built-in list answers.
#[test]
fn an_installed_package_without_a_help_item_leaves_help_unanswered() {
    use crate::help_screens::form_for;
    let help = crate::help_source::HelpCommands {
        commands: Vec::new(),
        refused: Vec::new(),
        source: crate::help_source::HelpSource::Installed(std::path::PathBuf::from("share/ryeos")),
    };
    for words in [&["help"][..], &["help", "--all"], &["commands"]] {
        let rest: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        assert_eq!(form_for(&rest, &help), None, "{words:?}");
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
