//! The request's `Origin` header is read in one place. A second reader would
//! be a second opinion about which site a request came from.

use std::path::{Path, PathBuf};

const ALLOWED: &str = "ryeos-api/src/routes/response_modes/cors_policy.rs";

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// A lookup of the text `origin` on something that is, or may be, a header
/// map: its last name mentions headers (or is a one or two letter name), or
/// the text is not spelled in lower case (a JSON key is; a header may be).
fn lookups_by_text(source: &str) -> bool {
    let squeezed: String = source.chars().filter(|c| !c.is_whitespace()).collect();
    ["get", "get_all", "contains_key", "remove"]
        .iter()
        .any(|method| {
            let needle = format!(".{method}(\"");
            squeezed.match_indices(&needle).any(|(at, _)| {
                let rest = &squeezed[at + needle.len()..];
                let Some(end) = rest.find('"') else {
                    return false;
                };
                let key = &rest[..end];
                if !key.eq_ignore_ascii_case("origin") {
                    return false;
                }
                if key != "origin" {
                    return true;
                }
                let mut before = squeezed[..at].trim_end_matches("()");
                before = before.trim_end_matches(')');
                let name: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let name = name.to_ascii_lowercase();
                name.contains("head") || name.contains("hdr") || name.len() <= 2
            })
        })
}

/// Whether `source` looks the request's `Origin` header up: the typed name,
/// a name built from text, or a lookup by the text itself on something named
/// for headers, in any case and however it is wrapped across lines.
fn reads_origin_header(source: &str) -> bool {
    let squeezed: String = source
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    squeezed.contains("header::origin")
        || squeezed.contains("from_static(\"origin\")")
        || squeezed.contains("from_bytes(b\"origin\")")
        || lookups_by_text(source)
        || source
            .lines()
            .any(|line| line.contains("header::{") && line.contains("ORIGIN"))
}

#[test]
fn only_the_cors_policy_reads_the_origin_header() {
    let daemon = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&daemon, &mut files);
    rust_files(&daemon.join("../bin/daemon/src"), &mut files);
    let mut readers: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = path.to_string_lossy();
            !text.contains("/tests/") && !text.contains("/target/")
        })
        .filter(|path| reads_origin_header(&std::fs::read_to_string(path).unwrap()))
        .map(|path| {
            path.canonicalize()
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|path| !path.ends_with(ALLOWED))
        .collect();
    readers.sort();
    assert!(
        readers.is_empty(),
        "only {ALLOWED} may read the Origin header: {readers:?}"
    );
}

#[test]
fn the_guard_sees_every_spelling_of_the_lookup() {
    for planted in [
        "let o = headers.get(header::ORIGIN);",
        "let o = request.headers()\n    .get(\"origin\");",
        "let o = headers.get(\"Origin\");",
        "let _ = h\n    .get(\"Origin\");",
        "let o = parts.headers.get(\"ORIGIN\");",
        "let n = HeaderName::from_static(\"origin\");",
        "use axum::http::header::{ORIGIN, VARY};",
        "headers.contains_key(\"origin\")",
    ] {
        assert!(reads_origin_header(planted), "{planted}");
    }
    for innocent in [
        "let o = payload.get(\"origin\").and_then(Value::as_str);",
        "let o = request_json\n    .get(\"origin\");",
        "let origin = \"origin\";",
    ] {
        assert!(!reads_origin_header(innocent), "{innocent}");
    }
}
