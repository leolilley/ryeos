// clippy.toml bans the Ed25519 library's plain signature check
// (`signature::Verifier::verify`, `VerifyingKey::verify_prehashed`): every
// verification goes through Lillux's strict path. This guard fails on every
// way the ban could be lifted unseen, over every source tree the workspace
// lints (crates/, tests/, integrations/; a top-level tools/ must not appear
// unscanned):
// * an `allow` or `expect` of `clippy::disallowed_methods`, or of the
//   `clippy::all` or `clippy::style` groups that contain it, attribute or
//   `cfg_attr`, crate- or item-level, other than the listed ones;
// * a Cargo `[lints]` or `[workspace.lints]` table that names the lint or
//   either group;
// * any clippy.toml or .clippy.toml besides the repository root's, which would
//   replace the root configuration for its crate;
// * a flag that lowers lints from outside the manifests: `--cap-lints`, or
//   `-A`/`--allow` naming a clippy lint or `warnings`, in a .cargo config's
//   rustflags or in a workflow's command lines.
// An attribute is read whole, so one rustfmt spreads over lines is caught.
// The listed allowances are one in production, inside the strict wrapper,
// where the plain check tells a non-strict-only signature from an invalid
// one, and one test that shows the library's plain check accepting what the
// strict path refuses. vendor/ is not scanned: the workspace excludes it, so
// clippy never lints it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The lint and the groups that contain it.
const LINT_NAMES: &[&str] = &["clippy::disallowed_methods", "clippy::all", "clippy::style"];
/// The same names as Cargo lint-table keys.
const TABLE_KEYS: &[&str] = &["disallowed_methods", "disallowed-methods", "all", "style"];
const SCANNED_ROOTS: &[&str] = &["crates", "tests", "integrations"];
const SKIPPED_DIRS: &[&str] = &["target", "node_modules", ".git"];

/// (file, owning function, lint) of every allowed lifting.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "crates/kernel/lillux/src/crypto/key.rs",
        "verify",
        "clippy::disallowed_methods",
    ),
    (
        "crates/kernel/lillux/src/crypto/key.rs",
        "an_ed25519_signature_valid_only_non_strictly_gets_its_own_code",
        "clippy::disallowed_methods",
    ),
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if !SKIPPED_DIRS.contains(&name) {
                files(&path, out);
            }
        } else {
            out.push(path);
        }
    }
}

/// The function an attribute at `offset` belongs to: the next `fn` after it
/// when the attribute sits on an item, else the last `fn` before it.
fn owning_function(text: &str, offset: usize) -> String {
    let name_after = |at: usize| -> String {
        text[at + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    let line_start = text[..offset].rfind('\n').map_or(0, |n| n + 1);
    let line_end = text[offset..].find('\n').map_or(text.len(), |n| offset + n);
    let rest = &text[line_end..];
    let next_fn = rest.find("fn ").map(|n| line_end + n);
    let next_brace = rest.find(['{', ';']).map(|n| line_end + n);
    // The line the attribute starts on, read from its first character.
    let head = text[line_start..].trim_start();
    if head.starts_with("#![") {
        // An inner attribute lifts the lint for its whole module or crate.
        return String::from("<module>");
    }
    let on_item = head.starts_with('#');
    match (on_item, next_fn, next_brace) {
        (true, Some(at), Some(brace)) if at < brace => name_after(at),
        _ => text[..offset]
            .rfind("fn ")
            .map_or_else(|| String::from("<no function>"), name_after),
    }
}

/// Every allow or expect of the lint or its groups in Rust source, as
/// (owning function, lint). Each `#[..]` or `#![..]` attribute is read whole,
/// up to its matching bracket and with its whitespace removed, so one rustfmt
/// spreads over several lines is read as one.
fn rust_liftings(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find('#') {
        let start = from + at;
        from = start + 1;
        let rest = &text[start + 1..];
        let open = if rest.starts_with('[') {
            1
        } else if rest.starts_with("![") {
            2
        } else {
            continue;
        };
        let mut depth = 0_i32;
        let mut end = None;
        for (index, character) in rest[open - 1..].char_indices() {
            match character {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + open + index + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            continue;
        };
        let attribute: String = text[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !(attribute.contains("allow(") || attribute.contains("expect(")) {
            continue;
        }
        for name in LINT_NAMES {
            let mut search = 0;
            while let Some(position) = attribute[search..].find(name) {
                let after = search + position + name.len();
                let whole =
                    !attribute[after..].starts_with(|c: char| c.is_alphanumeric() || c == '_');
                if whole {
                    found.push((owning_function(text, start), name.to_string()));
                }
                search = after;
            }
        }
    }
    found
}

/// Every flag that lowers lints from outside the manifests: `--cap-lints`,
/// or `-A`/`--allow` naming a clippy lint or `warnings`, in a cargo config's
/// rustflags or a workflow's command lines.
fn flag_liftings(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let compact: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
        let lowers = compact.contains("--cap-lints")
            || ["-A", "--allow", "--allow="].iter().any(|flag| {
                ["clippy::", "warnings"].iter().any(|lint| {
                    compact.contains(&format!("{flag} {lint}"))
                        || compact.contains(&format!("{flag}{lint}"))
                        || compact.contains(&format!("\"{flag}\", \"{lint}"))
                })
            });
        if lowers {
            found.push(compact);
        }
    }
    found
}

/// Every lint-table line in a Cargo manifest that names the lint or a group
/// containing it.
fn manifest_liftings(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut in_lints = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_lints = trimmed.contains("lints");
            continue;
        }
        if !in_lints || trimmed.starts_with('#') {
            continue;
        }
        let key = trimmed
            .split(['=', '.'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        let inline_names_one = trimmed.contains('{')
            && TABLE_KEYS.iter().any(|name| {
                trimmed.contains(&format!("{name} ")) || trimmed.contains(&format!("{name}="))
            });
        if TABLE_KEYS.contains(&key) || inline_names_one {
            found.push(trimmed.to_owned());
        }
    }
    found
}

fn is_clippy_config(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("clippy.toml" | ".clippy.toml")
    )
}

#[test]
fn the_plain_ed25519_check_is_lifted_only_where_listed() {
    let root = repository_root();
    assert!(
        !root.join("tools").exists(),
        "a top-level tools/ exists: add it to SCANNED_ROOTS"
    );
    let mut all = Vec::new();
    for scanned in SCANNED_ROOTS {
        files(&root.join(scanned), &mut all);
    }
    let guard = Path::new(file!())
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let mut found = BTreeSet::new();
    let mut manifests = Vec::new();
    let mut configs = Vec::new();
    let mut flags = Vec::new();
    // Cargo configs anywhere in the scanned trees or at the root, and the
    // workflows, may lower lints by flag.
    files(&root.join(".cargo"), &mut all);
    files(&root.join(".github/workflows"), &mut all);
    for path in all {
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if is_clippy_config(&path) {
            configs.push(relative.clone());
        }
        let in_cargo_config = path
            .parent()
            .and_then(|parent| parent.file_name())
            .is_some_and(|parent| parent == ".cargo");
        let is_workflow = relative.starts_with(".github/workflows/");
        if (in_cargo_config || is_workflow)
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            for line in flag_liftings(&text) {
                flags.push(format!("{relative}: {line}"));
            }
        }
        if name == "Cargo.toml" {
            let text = std::fs::read_to_string(&path).expect("read manifest");
            for line in manifest_liftings(&text) {
                manifests.push(format!("{relative}: {line}"));
            }
        }
        if name.ends_with(".rs") && name != guard {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (function, lint) in rust_liftings(&text) {
                found.insert((relative.clone(), function, lint));
            }
        }
    }
    let root_manifest =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("read the workspace manifest");
    for line in manifest_liftings(&root_manifest) {
        manifests.push(format!("Cargo.toml: {line}"));
    }
    let expected: BTreeSet<(String, String, String)> = ALLOWED
        .iter()
        .map(|(file, function, lint)| (file.to_string(), function.to_string(), lint.to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&expected).collect();
    let stale: Vec<_> = expected.difference(&found).collect();
    assert!(
        unlisted.is_empty()
            && stale.is_empty()
            && manifests.is_empty()
            && configs.is_empty()
            && flags.is_empty(),
        "the ban on the plain Ed25519 check is lifted unseen.\n  new allow/expect (verify \
         through lillux::crypto::PublicKey::verify instead): {unlisted:#?}\n  listed but gone: \
         {stale:#?}\n  lint tables naming it: {manifests:#?}\n  extra clippy configs: \
         {configs:#?}\n  lint-lowering flags: {flags:#?}"
    );
}

#[test]
fn a_planted_expect_a_group_allow_and_a_cfg_attr_allow_are_found() {
    let planted = "fn one() {\n    #[expect(clippy::disallowed_methods)]\n    let x = 1;\n}\n\
                   #[allow(clippy::all)]\nfn two() {}\n\
                   #![allow(clippy::style)]\n\
                   #[cfg_attr(test, allow(clippy::disallowed_methods))]\nfn three() {}\n";
    let found = rust_liftings(planted);
    assert_eq!(
        found,
        [
            ("one".to_owned(), "clippy::disallowed_methods".to_owned()),
            ("two".to_owned(), "clippy::all".to_owned()),
            ("<module>".to_owned(), "clippy::style".to_owned()),
            ("three".to_owned(), "clippy::disallowed_methods".to_owned()),
        ]
    );
    // A longer lint name that only starts with a group's name is not one.
    assert!(rust_liftings("#[allow(clippy::all_kinds_of_things)]\nfn f() {}\n").is_empty());
    // Mentioning the lint outside an allow or expect is not a lifting.
    assert!(rust_liftings("// clippy::disallowed_methods is banned\n").is_empty());
}

#[test]
fn a_planted_lint_table_is_found_and_the_shape_lints_are_not() {
    assert_eq!(
        manifest_liftings("[lints.clippy]\ndisallowed_methods = \"allow\"\n"),
        ["disallowed_methods = \"allow\""]
    );
    assert_eq!(
        manifest_liftings(
            "[workspace.lints.clippy]\nstyle = { level = \"allow\", priority = -1 }\n"
        ),
        ["style = { level = \"allow\", priority = -1 }"]
    );
    assert_eq!(
        manifest_liftings("[lints]\nclippy = { all = \"allow\" }\n"),
        ["clippy = { all = \"allow\" }"]
    );
    assert!(
        manifest_liftings(
            "[workspace.lints.clippy]\nresult_large_err = \"allow\"\ntype_complexity = \"allow\"\n\
             [lints]\nworkspace = true\n"
        )
        .is_empty()
    );
}

#[test]
fn a_second_clippy_config_is_recognised() {
    assert!(is_clippy_config(Path::new("crates/x/clippy.toml")));
    assert!(is_clippy_config(Path::new("crates/x/.clippy.toml")));
    assert!(!is_clippy_config(Path::new("crates/x/Cargo.toml")));
}

#[test]
fn an_allowance_is_attributed_to_its_function() {
    let on_item = "#[test]\n#[allow(clippy::disallowed_methods)]\nfn plant() {\n}\n";
    assert_eq!(
        owning_function(on_item, on_item.find("allow(").unwrap()),
        "plant"
    );
    let inside = "fn verify() {\n    #[allow(clippy::disallowed_methods)]\n    let x = {\n        1\n    };\n}\n";
    assert_eq!(
        owning_function(inside, inside.find("allow(").unwrap()),
        "verify"
    );
}

#[test]
fn a_planted_multi_line_allow_is_found() {
    let planted = "fn quiet() {\n    #[allow(\n        clippy::too_many_lines,\n        clippy::disallowed_methods,\n    )]\n    let x = 1;\n}\n";
    assert_eq!(
        rust_liftings(planted),
        [("quiet".to_owned(), "clippy::disallowed_methods".to_owned())]
    );
    let item = "#[expect(\n    clippy::style\n)]\nfn styled() {}\n";
    assert_eq!(
        rust_liftings(item),
        [("styled".to_owned(), "clippy::style".to_owned())]
    );
}

#[test]
fn a_planted_lint_lowering_flag_is_found_and_unrelated_flags_are_not() {
    for planted in [
        "rustflags = [\"-A\", \"clippy::disallowed_methods\"]",
        "        run: cargo clippy --workspace -- -A clippy::disallowed_methods",
        "          RUSTFLAGS=\"--cap-lints allow\" cargo clippy",
        "        run: cargo clippy -- -Awarnings",
        "        run: cargo clippy -- --allow clippy::style",
    ] {
        assert_eq!(flag_liftings(planted).len(), 1, "{planted}");
    }
    for unrelated in [
        "          RUSTFLAGS='-C target-feature=+crt-static' cargo build \\",
        "          RUSTFLAGS=\"-W rust-2024-compatibility\" \\",
        "              --allow-draft \\",
        "        run: cargo clippy --workspace --all-targets --all-features -- -D warnings",
    ] {
        assert!(flag_liftings(unrelated).is_empty(), "{unrelated}");
    }
}
