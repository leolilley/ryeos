//! Every command that sets a grant label says the grant's holder can read it,
//! in the command's own help and in the shipped CLI doc line.

use std::path::PathBuf;

fn repo_file(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

const COMMAND_SENTENCE: &str = "can read the label through identity/grants/list";
const DOC_SENTENCE: &str =
    "can read its label (`identity/grants/list` shows each key its own grants)";

#[test]
fn each_command_that_sets_a_grant_label_says_the_holder_can_read_it() {
    for command in ["authorize-key", "authorize-client", "admission-token"] {
        let text = repo_file(&format!("bundles/core/.ryeos/node/commands/{command}.yaml"));
        let description = text
            .lines()
            .find(|line| line.starts_with("description: "))
            .unwrap_or_else(|| panic!("{command} has no description"));
        assert!(
            description.contains(COMMAND_SENTENCE),
            "{command}'s help does not say the holder can read the label"
        );
    }
}

#[test]
fn the_cli_doc_line_for_each_label_command_carries_the_sentence() {
    let doc = repo_file("bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/cli/operator.md");
    for command in ["authorize-key", "admission-token"] {
        let line = doc
            .lines()
            .find(|line| line.starts_with(&format!("- `ryeos {command}")))
            .unwrap_or_else(|| panic!("the doc has no line for {command}"));
        assert!(
            line.contains(DOC_SENTENCE),
            "the doc line for {command} does not say the holder can read the label"
        );
    }
}
