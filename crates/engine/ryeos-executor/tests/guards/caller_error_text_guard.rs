//! No error text built from a cause reaches a caller without the diagnostics
//! capability.
//!
//! The answers a caller receives and the errors a thread stores carry a code
//! and a step, or a fixed text. The cause (a path, an operating-system
//! message, an engine or Lillux text) goes to the thread's diagnostics record
//! or the node log. This guard reads the non-test source of the executor and
//! fails when an error binding's text (`{error}`, `{err:#}`, `{e:?}`,
//! `error.to_string()`, a `format!` argument that is an error binding) appears
//! inside the arguments of a constructor that reaches a caller. A site that
//! only a holder of the diagnostics capability can reach goes in `ALLOWED`
//! with the file and line of the check that keeps it out; an entry with no
//! check fails the guard.
//!
//! The guard knows the error bindings by name (`BINDINGS`: `error`, `err`,
//! `e`, `cause`, `join_err`, `source`, `failure`) and the constructors by name
//! (`GUARDED`). An error held under another name, or reached through a
//! constructor not listed, is not seen: a new binding name or guarded
//! constructor is added to those lists in the change that introduces it. A
//! launch-policy refusal's project paths stay project-relative, as the
//! sourced-run write refusal names them.

use std::path::{Path, PathBuf};

/// Constructors whose arguments reach a caller or a stored thread error.
const GUARDED: &[&str] = &[
    "SubprocessRunFailed",
    "MethodFailed",
    "CapabilityRejected",
    "SchemaMisconfigured",
    "LaunchPreparationFailed",
    "HostAccessRefusal::new(",
    "typed_failure(",
    "rebind_refusal(",
    "LaunchPolicyForbidden",
];

/// Names an error is bound to in the guarded sites.
const BINDINGS: &[&str] = &[
    "error", "err", "e", "cause", "join_err", "source", "failure",
];

/// A guarded site reachable only with the diagnostics capability: the file,
/// the constructor, and `path:line` of the capability check that keeps every
/// other caller out. Nothing is allowed today.
const ALLOWED: &[(&str, &str, &str)] = &[];

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The text from `start` to the bracket that closes the first `{` or `(`
/// after it.
fn span_from(text: &str, start: usize) -> &str {
    let bytes = text.as_bytes();
    let mut open = start;
    while open < bytes.len() && bytes[open] != b'{' && bytes[open] != b'(' {
        open += 1;
    }
    let mut depth = 0usize;
    for (offset, byte) in bytes[open..].iter().enumerate() {
        match byte {
            b'{' | b'(' => depth += 1,
            b'}' | b')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[start..open + offset + 1];
                }
            }
            _ => {}
        }
    }
    &text[start..]
}

/// Whether `span` formats an error binding's text.
fn formats_an_error(span: &str) -> bool {
    let bytes = span.as_bytes();
    for name in BINDINGS {
        // `{name}`, `{name:#}`, `{name:?}`, `{name:#?}`
        for suffix in ["}", ":#}", ":?}", ":#?}"] {
            if span.contains(&format!("{{{name}{suffix}")) {
                return true;
            }
        }
        // `name.to_string()` and a bare `, name` format argument
        for pattern in [format!("{name}.to_string()"), format!(", {name}")] {
            let mut from = 0;
            while let Some(found) = span[from..].find(&pattern) {
                let at = from + found;
                let before_ok =
                    at == 0 || !is_ident_byte(bytes[at - 1]) || pattern.starts_with(',');
                let after = at + pattern.len();
                let after_ok =
                    pattern.ends_with(')') || after >= bytes.len() || !is_ident_byte(bytes[after]);
                if before_ok && after_ok {
                    return true;
                }
                from = at + 1;
            }
        }
    }
    false
}

/// `(constructor, line)` of every guarded constructor in `source` (its
/// non-test part) whose arguments format an error.
fn violations_in(source: &str) -> Vec<(&'static str, usize)> {
    let body = match source.find("#[cfg(test)]") {
        Some(at) => &source[..at],
        None => source,
    };
    let mut found = Vec::new();
    for constructor in GUARDED {
        let mut from = 0;
        while let Some(at) = body[from..].find(constructor) {
            let start = from + at;
            if formats_an_error(span_from(body, start)) {
                found.push((*constructor, body[..start].matches('\n').count() + 1));
            }
            from = start + constructor.len();
        }
    }
    found
}

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" {
                source_files(&path, files);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            files.push(path);
        }
    }
}

/// An allow-list entry is valid only if its check names an existing file and
/// a line.
fn allowed_entry_is_valid(root: &Path, check: &str) -> bool {
    let Some((file, line)) = check.rsplit_once(':') else {
        return false;
    };
    line.parse::<usize>().is_ok() && root.join(file).is_file()
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

#[test]
fn no_guarded_constructor_formats_an_error() {
    let root = repository_root();
    let mut files = Vec::new();
    source_files(&root.join("crates/engine/ryeos-executor/src"), &mut files);
    assert!(!files.is_empty());
    let mut failures = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("read source");
        let relative = file
            .strip_prefix(&root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        for (constructor, line) in violations_in(&source) {
            let allowed = ALLOWED
                .iter()
                .any(|(path, name, _)| *path == relative && *name == constructor);
            if !allowed {
                failures.push(format!("{relative}:{line} {constructor}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "error text reaches a caller without the diagnostics capability; settle each \
         site as a code and a step (the reason goes to the diagnostics record), or allow \
         it with the check that guards it:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_allowed_site_names_the_check_that_guards_it() {
    let root = repository_root();
    for (path, constructor, check) in ALLOWED {
        assert!(
            allowed_entry_is_valid(&root, check),
            "{path} {constructor}: `{check}` is not a file:line capability check"
        );
    }
}

#[test]
fn an_allowed_entry_with_no_check_fails() {
    let root = repository_root();
    assert!(!allowed_entry_is_valid(&root, ""));
    assert!(!allowed_entry_is_valid(&root, "no/such/file.rs:10"));
    assert!(!allowed_entry_is_valid(&root, "Cargo.toml:not-a-line"));
    assert!(allowed_entry_is_valid(&root, "Cargo.toml:1"));
}

#[test]
fn the_guard_catches_every_spelling_of_an_error_text() {
    let planted = [
        r#"DispatchError::SubprocessRunFailed { item_ref, detail: format!("{error:#}") }"#,
        r#"DispatchError::MethodFailed { kind, method, reason: format!("failed: {e}") }"#,
        r#"DispatchError::CapabilityRejected { reason: format!("{err:?}") }"#,
        r#"DispatchError::SchemaMisconfigured { kind, detail: error.to_string() }"#,
        r#"DispatchError::SubprocessRunFailed { item_ref, detail: format!("{}", cause) }"#,
        r#"let stored = typed_failure("code", &format!("{:#}", error));"#,
    ];
    for source in planted {
        assert_eq!(violations_in(source).len(), 1, "the guard missed: {source}");
    }
    // A fixed text, or a constructor of another kind, passes.
    let clean = [
        r#"DispatchError::MethodFailed { kind, method, reason: "fixed".to_owned() }"#,
        r#"DispatchError::Internal(anyhow::anyhow!("{error:#}"))"#,
        r#"let stored = typed_failure(code, "step");"#,
    ];
    for source in clean {
        assert!(violations_in(source).is_empty(), "false positive: {source}");
    }
}
