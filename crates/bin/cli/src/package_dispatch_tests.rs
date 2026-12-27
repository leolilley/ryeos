use super::*;
use crate::help_source::PackageCommands;

fn words(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|token| (*token).to_owned()).collect()
}

/// The refusal runs before the CLI's built-in commands, so with no package
/// every built-in still goes on: none of them is refused `package_not_found`.
#[test]
fn with_no_package_no_built_in_command_is_refused() {
    let package = PackageCommands::builtin_only();
    let share = std::path::Path::new("/nonexistent/share/ryeos");
    let mut built_ins: Vec<Vec<String>> = crate::lifecycle_commands::local_command_descriptors()
        .iter()
        .map(|command| words(command.tokens))
        .collect();
    built_ins.extend([
        words(&["help"]),
        words(&["--help"]),
        words(&["help", "start"]),
    ]);
    assert!(!built_ins.is_empty(), "the built-in list is not empty");
    for command in &built_ins {
        refuse_package_verb_without_install(command, &package, Some(share))
            .unwrap_or_else(|error| panic!("`ryeos {}` was refused: {error}", command.join(" ")));
    }
    for verb in PACKAGE_ONLY_VERBS {
        let error = refuse_package_verb_without_install(&words(verb), &package, Some(share))
            .expect_err("a package verb is refused with no package");
        let CliError::Refused(refusal) = &error else {
            panic!(
                "`ryeos {}` was not a coded refusal: {error}",
                verb.join(" ")
            );
        };
        assert_eq!(refusal.code(), PACKAGE_NOT_FOUND);
    }
}
