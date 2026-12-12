//! Every HTTP client the shipped code builds comes from this crate's builders.
//!
//! The crate's builders are where proxy settings and the loopback exemption
//! are decided, and the one place a reader looks to see how a node reaches
//! the network. This guard reads the non-test source of every crate and
//! bundle and fails on a `reqwest` client built any other way: a plain
//! `Client::builder()`, `Client::new()` or the free `get` function.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: &[&str] = &[
    "Client::builder(",
    "Client::new(",
    "ClientBuilder::new(",
    "reqwest::get(",
    "reqwest::blocking::get(",
];

const ROOTS: &[&str] = &["crates", "bundles"];

/// The crate whose source holds the builders.
const EGRESS_SOURCE: &str = "crates/support/ryeos-http-egress/src";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the workspace root is three levels above this crate")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name == "target" || name == "tests" || name == "node_modules" || name == ".git" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The text before the first `#[cfg(test)]`: test modules close a file.
fn non_test_text(text: &str) -> &str {
    text.find("#[cfg(test)]").map_or(text, |end| &text[..end])
}

/// Where `text` builds a `reqwest` client other than through the egress
/// builders, as `line: pattern` strings.
fn client_sites(text: &str) -> Vec<String> {
    if !text.contains("reqwest") {
        return Vec::new();
    }
    let body = non_test_text(text);
    let mut sites = Vec::new();
    for pattern in FORBIDDEN {
        for (at, _) in body.match_indices(pattern) {
            let line = body[..at].matches('\n').count() + 1;
            sites.push(format!("{line}: {pattern}"));
        }
    }
    sites
}

#[test]
fn no_http_client_is_built_outside_the_egress_builders() {
    let root = workspace_root();
    let mut files = Vec::new();
    for top in ROOTS {
        rust_files(&root.join(top), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} source files; the workspace root was not found",
        files.len()
    );
    let mut found = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with(EGRESS_SOURCE) {
            continue;
        }
        let text = fs::read_to_string(&file).unwrap();
        for site in client_sites(&text) {
            found.push(format!("{relative}:{site}"));
        }
    }
    assert!(
        found.is_empty(),
        "an HTTP client is built outside `ryeos-http-egress` (use `client_builder`, \
         `blocking_client_builder` or their `from`/loopback forms):\n{}",
        found.join("\n")
    );
}

#[test]
fn a_planted_client_is_found_and_the_builders_and_test_code_are_not() {
    let planted =
        "use reqwest::Client;\nfn f() {\n    let c = reqwest::Client::builder().build();\n}\n";
    assert_eq!(
        client_sites(planted),
        vec!["3: Client::builder(".to_owned()]
    );
    let blocking = "fn f() { let c = reqwest::blocking::Client::new(); }\n";
    assert_eq!(client_sites(blocking), vec!["1: Client::new(".to_owned()]);
    let free = "fn f() { let r = reqwest::get(\"http://x\"); }\n";
    assert_eq!(client_sites(free), vec!["1: reqwest::get(".to_owned()]);
    let through = "fn f() { let b = ryeos_http_egress::client_builder().build(); }\n";
    assert!(client_sites(through).is_empty());
    let test_only =
        "use reqwest::Client;\n#[cfg(test)]\nmod t {\n    fn f() { reqwest::Client::new(); }\n}\n";
    assert!(client_sites(test_only).is_empty());
    let other_library = "fn f() { let c = hyper::Client::new(); }\n";
    assert!(client_sites(other_library).is_empty());
}
