//! The daemon serves one node: the app root it was started on, carried in its
//! config as `config.app_root`. Daemon-side code never looks its root up
//! again from the process environment or the user's data directory. A daemon
//! started by the host service runs with no `RYEOS_APP_ROOT` and with the
//! account's own home, so such a lookup resolves the user's default app root
//! and a daemon on another root would write that root's files.
//!
//! The root is resolved once, where the process starts: node-runtime's
//! `Config` (from `--app-root`, then the variable, then the default), and the
//! resolver functions' own definitions in `roots.rs`. This guard fails on any
//! other use of those resolvers, called or taken as a value, path-qualified or
//! imported, any read of the variable, and any use of the user-directory
//! crates (`dirs`, `directories`) or lookup of the user's own directories, in
//! the production text of the daemon-side crates.
//!
//! A read of `HOME` or an XDG variable is out of scope on purpose: it names
//! the account's directories, not the node's, and the one daemon-side read
//! today compares a path to refuse (a push from the home directory); it
//! resolves no root.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The crates whose code runs inside the daemon process.
const SWEPT: &[&str] = &[
    "crates/bin/daemon/src",
    "crates/daemon",
    "crates/engine",
    "crates/kernel",
    "crates/state",
];

/// What resolves a root from the environment or the user's own directories.
/// A lookup that starts with a name matches only where no longer name ends in
/// it (`home_dir(` but not `node_home_dir(`, `dirs::` but not
/// `project_dirs::`). Any path into the user-directory crates is refused, so
/// their free functions (`dirs::data_dir()` and the rest) need no list of
/// their own. The names are split so this file is not itself a caller to
/// other guards that search the workspace.
const LOOKUPS: &[&str] = &[
    concat!("di", "rs::"),
    concat!("direc", "tories::"),
    concat!("var(\"RYEOS_", "APP_ROOT\")"),
    concat!("var_os(\"RYEOS_", "APP_ROOT\")"),
    concat!(".data_", "dir()"),
    concat!("data_local_", "dir("),
    concat!("home_", "dir("),
    concat!("config_", "dir("),
    concat!("BaseDirs::", "new("),
    concat!("ProjectDirs::", "from("),
];

/// The resolvers in `roots`. A path to one (`roots::app_root`) is refused
/// whether it is called or taken as a function value, and a `use` may import
/// one by name so that a call reads `app_root()` with no path in front of it.
const RESOLVERS: &[&str] = &[
    concat!("app_", "root"),
    concat!("install_", "root"),
    concat!("runtime_", "root"),
    concat!("bundle_", "roots"),
    concat!("platform_default_", "app_root"),
];

/// The process-start sites: the resolvers themselves, and the daemon's config
/// resolution from its command line.
const START_SITES: &[&str] = &[
    "crates/engine/ryeos-engine/src/roots.rs",
    "crates/engine/ryeos-node-runtime/src/config.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root above crates/daemon/ryeos-app")
        .to_path_buf()
}

fn production_sources(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            production_sources(&path, out);
        } else if kind.is_file()
            && path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `lookup` occurs in `text`; one that starts with a name must not
/// follow a name byte.
fn has_lookup(text: &str, lookup: &str) -> bool {
    let bounded = lookup.as_bytes().first().copied().is_some_and(is_name_byte);
    text.match_indices(lookup)
        .any(|(at, _)| !bounded || at == 0 || !is_name_byte(text.as_bytes()[at - 1]))
}

/// Each `roots::<resolver>` path in `text` that is the whole name, not the
/// start of a longer one.
fn resolver_paths(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for resolver in RESOLVERS {
        let path = format!("roots::{resolver}");
        let hit = text.match_indices(&path).any(|(at, _)| {
            text.as_bytes()
                .get(at + path.len())
                .is_none_or(|&next| !is_name_byte(next))
        });
        if hit {
            found.push(path);
        }
    }
    found
}

/// The crate a `use` statement starts from, when it is a user-directory
/// crate: `use dirs::..`, `use ::directories as d` and the like.
fn user_directory_crate(statement: &str) -> Option<&'static str> {
    let path = statement.strip_prefix("use ")?.trim_start();
    let path = path.strip_prefix("::").unwrap_or(path);
    [concat!("di", "rs"), concat!("direc", "tories")]
        .into_iter()
        .find(|name| {
            path.strip_prefix(name)
                .is_some_and(|rest| rest.bytes().next().is_none_or(|next| !is_name_byte(next)))
        })
}

/// The `use` statements of `text`, each from `use` to its `;`.
fn use_statements(text: &str) -> Vec<&str> {
    let mut statements = Vec::new();
    for (at, _) in text.match_indices("use ") {
        let before = &text[..at];
        let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
        let prefix = before[line_start..].trim();
        let item_start = prefix.is_empty()
            || prefix == "pub"
            || (prefix.starts_with("pub(") && prefix.ends_with(')'));
        if !item_start {
            continue;
        }
        let end = text[at..].find(';').map_or(text.len(), |semi| at + semi);
        statements.push(&text[at..end]);
    }
    statements
}

/// What a `use` imports from `roots` that lets a resolver be called without
/// its path: a resolver by name (`roots::app_root`, or inside
/// `roots::{..}`), every item (`roots::*`), or the module under another name
/// (`roots as r` or `roots::{self as r}`, after which `r::app_root()` has no
/// `roots::` in front).
fn roots_imports(statement: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in statement.match_indices("roots") {
        if at > 0 && is_name_byte(statement.as_bytes()[at - 1]) {
            continue;
        }
        let rest = &statement[at + "roots".len()..];
        if rest.trim_start().starts_with("as ") {
            found.push("roots as".to_owned());
            continue;
        }
        let Some(rest) = rest.strip_prefix("::") else {
            continue;
        };
        let rest = rest.trim_start();
        let imported = if let Some(group) = rest.strip_prefix('{') {
            let mut depth = 1usize;
            let end = group
                .char_indices()
                .find(|&(_, c)| {
                    match c {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .map_or(group.len(), |(close, _)| close);
            &group[..end]
        } else {
            rest
        };
        let mut names = imported
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '*'))
            .filter(|name| !name.is_empty());
        if rest.starts_with('{') {
            let names: Vec<&str> = names.collect();
            for (index, name) in names.iter().enumerate() {
                if *name == "*" || RESOLVERS.contains(name) {
                    found.push(format!("roots::{{{name}}}"));
                } else if *name == "self" && names.get(index + 1) == Some(&"as") {
                    found.push("roots::{self as}".to_owned());
                }
            }
        } else if let Some(name) = names.next()
            && (name == "*" || RESOLVERS.contains(&name))
        {
            found.push(format!("roots::{name}"));
        }
    }
    found
}

/// Each (file, lookup) the production `text` of `relative` makes.
fn lookups_in(relative: &str, text: &str) -> Vec<String> {
    let production = rust_source_text::production_text(relative, text);
    let mut found: Vec<String> = LOOKUPS
        .iter()
        .filter(|lookup| has_lookup(&production, lookup))
        .map(|lookup| format!("{relative}: {lookup}"))
        .collect();
    for path in resolver_paths(&production) {
        found.push(format!("{relative}: {path}"));
    }
    for statement in use_statements(&production) {
        if let Some(name) = user_directory_crate(statement) {
            found.push(format!("{relative}: use {name}"));
        }
        for import in roots_imports(statement) {
            found.push(format!("{relative}: use .. {import}"));
        }
    }
    found
}

#[test]
fn daemon_side_code_never_resolves_its_root_from_the_environment() {
    let root = workspace_root();
    let mut files = Vec::new();
    for crate_dir in SWEPT {
        production_sources(&root.join(crate_dir), &mut files);
    }
    assert!(files.len() > 300, "the sweep found {} files", files.len());
    let mut found = Vec::new();
    let mut start_sites_seen = Vec::new();
    for file in &files {
        let relative = file
            .strip_prefix(&root)
            .expect("source under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let hits = lookups_in(&relative, &text);
        if START_SITES.contains(&relative.as_str()) {
            if !hits.is_empty() {
                start_sites_seen.push(relative);
            }
            continue;
        }
        found.extend(hits);
    }
    assert!(
        found.is_empty(),
        "daemon-side code resolves a root from the environment or the user's data directory; \
         use the daemon's `config.app_root` (a host-service daemon has no RYEOS_APP_ROOT, so \
         the lookup lands on the user's default app root):\n{}",
        found.join("\n")
    );
    start_sites_seen.sort();
    assert_eq!(
        start_sites_seen, START_SITES,
        "a listed start site no longer resolves the root; remove it from START_SITES"
    );
}

#[test]
fn the_guard_turns_red_on_a_planted_lookup() {
    let planted = concat!(
        "pub fn projects(state: &AppState) -> PathBuf {\n",
        "    ryeos_engine::roots::",
        "app_root().unwrap().join(\".ryeos\")\n}\n",
        "fn other() { std::env::var_os(\"RYEOS_",
        "APP_ROOT\"); }\n"
    );
    assert_eq!(lookups_in("planted.rs", planted).len(), 2);
    // Under test, and through the node's own config, nothing is found.
    let fine = concat!(
        "fn projects(state: &AppState) -> PathBuf { state.config.app_root.clone() }\n",
        "#[cfg(test)]\nmod tests {\n    fn t() { ryeos_engine::roots::",
        "app_root(); }\n}\n"
    );
    assert!(lookups_in("fine.rs", fine).is_empty());
}

#[test]
fn the_guard_turns_red_on_an_imported_resolver_or_a_user_directory() {
    let planted = concat!(
        "use ryeos_engine::roots::",
        "app_root;\n",
        "pub(crate) use ryeos_engine::roots::{InstallRoot, ",
        "bundle_roots as listed};\n",
        "use crate::roots::*;\n",
        "use ryeos_engine::roots as r;\n",
        "use ryeos_engine::{roots::{self as engine_roots, InstallRoot}, trust};\n",
        "fn home() { let _ = home_",
        "dir(); let _ = BaseDirs::",
        "new(); }\n",
        "use di",
        "rs::data_dir;\n",
        "use direc",
        "tories as d;\n",
        "fn data() { let _ = di",
        "rs::data_dir(); let resolve = ryeos_engine::roots::",
        "install_root; }\n",
    );
    let mut found = lookups_in("planted.rs", planted);
    found.sort();
    assert_eq!(
        found,
        [
            "planted.rs: BaseDirs::new(",
            concat!("planted.rs: di", "rs::"),
            "planted.rs: home_dir(",
            concat!("planted.rs: roots::", "app_root"),
            concat!("planted.rs: roots::", "install_root"),
            "planted.rs: use .. roots as",
            "planted.rs: use .. roots::*",
            concat!("planted.rs: use .. roots::", "app_root"),
            concat!("planted.rs: use .. roots::{", "bundle_roots}"),
            "planted.rs: use .. roots::{self as}",
            concat!("planted.rs: use direc", "tories"),
            concat!("planted.rs: use di", "rs"),
        ]
    );
    // A type imported from `roots`, the module itself (bare or as `self`), a
    // longer name ending in a lookup, a module whose name ends in `dirs`, and a
    // sentence that only says "use", find nothing.
    let fine = concat!(
        "use ryeos_engine::roots::{InstallRoot, RuntimeRoot};\n",
        "use ryeos_engine::roots;\n",
        "use ryeos_engine::roots::{self, InstallRoot};\n",
        "fn node_home_",
        "dir(state: &AppState) -> PathBuf { state.config.app_root.clone() }\n",
        "use crate::project_di",
        "rs::ProjectDirectory;\n",
        "fn listed(roots: &[PathBuf]) { let _ = install_root_",
        "of(roots); }\n",
        "/// Callers use roots only at start.\n",
    );
    assert!(lookups_in("fine.rs", fine).is_empty());
}
