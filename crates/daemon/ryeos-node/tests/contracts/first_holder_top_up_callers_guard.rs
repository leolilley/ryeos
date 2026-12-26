// The first holder's scope top-up adds capabilities to a grant, so it is the
// holder's own signed request, made by `ryeos init` over a stopped node and
// nowhere else. This guard pins that no request handler, no daemon code and
// no run can reach it: only `init.rs` calls the function that applies it, and
// no source outside the node crate and the command line's upgrade plan (which
// only reads the list) names the module.

use std::path::{Path, PathBuf};

use crate::rust_source_text;

const MODULE: &str = "first_holder_top_up";
const APPLY: &str = "first_holder_top_up::run(";

/// The one file that applies the top-up.
const APPLIED_IN: &str = "crates/daemon/ryeos-node/src/init.rs";

/// Where the module is named at all, outside its own folder: the node crate
/// itself, and the upgrade plan, which calls only `plan` (the read-only list).
const NAMED_IN: &[&str] = &[
    "crates/bin/cli/src/node_upgrade_first_holder.rs",
    "crates/daemon/ryeos-node/src/init.rs",
    "crates/daemon/ryeos-node/src/lib.rs",
];

const OWN_FOLDER: &str = "crates/daemon/ryeos-node/src/init/first_holder_top_up";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read directory") {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if !matches!(name, "tests" | "target" | "benches" | "examples") {
                sources(&path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !name.ends_with("tests.rs")
            && !name.ends_with("_tests.rs")
        {
            found.push(path);
        }
    }
}

#[test]
fn only_init_applies_the_first_holders_scope_top_up() {
    let root = repo_root();
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    let mut naming = Vec::new();
    let mut applying = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with(OWN_FOLDER) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read source");
        let production = rust_source_text::production_text(&relative, &source);
        if production.contains(MODULE) {
            naming.push(relative.clone());
        }
        if production.contains(APPLY) {
            applying.push(relative);
        }
    }
    naming.sort();
    assert_eq!(
        naming, NAMED_IN,
        "a file outside the node's init names the first holder's top-up: a request must never reach it"
    );
    assert_eq!(
        applying,
        [APPLIED_IN],
        "only `ryeos init` applies the first holder's scope top-up"
    );
}
