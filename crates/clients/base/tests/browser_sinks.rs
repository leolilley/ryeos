//! Source scans over the client tree for the places a value can reach a
//! browser sink that interprets it.
//!
//! * Every link target RyeOS hands Rune goes through one same-origin helper
//!   (`crates/clients/rune/src/links.rs`). No other Rust code calls Rune's
//!   `href`, makes a text-run link, or opens a URL through Rune.
//! * Rust writes the page's location in exactly the guarded places listed in
//!   [`GUARDED_RUST_SITES`], and assigns no `src`, markup or script anywhere.
//! * The JavaScript and pages RyeOS ships (`*.js` and `*.html` in
//!   `crates/clients/rune/pkg` and `crates/clients/rune/web`) use none of the markup, script or
//!   cross-document messaging APIs in [`BANNED_JS`], except the reviewed
//!   occurrences in [`JS_EXCEPTIONS`].
//!
//! * The one command a person copies out of a view (the consent command) is
//!   built at exactly one site, [`COPY_COMMAND_SITES`], and only from a
//!   bundle name the shared bundle-name rule admits and the daemon's hex
//!   digest. It is drawn as plain text; nothing writes it to a clipboard.
//!
//! A new occurrence of any of these fails here and needs review.

use std::fs;
use std::path::{Path, PathBuf};

fn clients_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the base crate sits under crates/clients")
        .to_path_buf()
}

/// This file names every banned token, so it is not scanned.
const THIS_FILE: &str = "base/tests/browser_sinks.rs";

/// Every file under `dir` with extension `ext`, by path relative to the
/// clients root, skipping build output.
fn files_with_extension(dir: &Path, ext: &str, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == "node_modules" || name.starts_with('.') {
                continue;
            }
            files_with_extension(&path, ext, out);
        } else if path.extension().and_then(|found| found.to_str()) == Some(ext) {
            let relative = path
                .strip_prefix(clients_root())
                .expect("under the clients root")
                .to_string_lossy()
                .replace('\\', "/");
            if relative == THIS_FILE {
                continue;
            }
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            out.push((relative, text));
        }
    }
}

fn client_rust_sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    files_with_extension(&clients_root(), "rs", &mut out);
    assert!(
        out.iter().any(|(path, _)| path == "rune/src/links.rs"),
        "the scan did not reach the Rune renderer's sources"
    );
    out
}

/// `.href(` with an argument: Rune's link builder. The argument-less
/// `.href()` reads an address and is not a sink.
fn href_calls(text: &str) -> usize {
    text.match_indices(".href(")
        .filter(|(at, token)| !text[at + token.len()..].trim_start().starts_with(')'))
        .count()
}

/// `word` as a whole identifier.
fn word_count(text: &str, word: &str) -> usize {
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    text.match_indices(word)
        .filter(|(at, _)| {
            let before = text[..*at].chars().next_back();
            let after = text[at + word.len()..].chars().next();
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
        .count()
}

/// The Rust calls that write the page's location, each at its one guarded
/// site: file, token, and how many times it may appear there.
const GUARDED_RUST_SITES: [(&str, &str, usize); 4] = [
    // `SetLocationHash`: a hash cannot change the document or its scheme.
    ("runtime/src/platform/web.rs", "set_hash(", 1),
    // `ReplaceSession`: same origin, and the path must be under /ui/launch/.
    ("runtime/src/platform/web.rs", ".assign(", 1),
    // The resume address: the page's own URL with its presentation named.
    ("runtime/src/platform/web.rs", "replace_state_with_url(", 1),
    // `OpenUrl`: only after `require_external_url` admits the scheme.
    ("runtime/src/platform/web.rs", "open_with_url", 1),
];

/// Rust tokens that may appear nowhere in the client tree.
const BANNED_RUST: [&str; 23] = [
    // Link targets and URL opening through Rune.
    ".link(",
    "open_url(",
    "open_url_same_tab(",
    "on_open_url(",
    "font_url(",
    "font_url_later(",
    // Location and history writes beyond the guarded sites.
    "set_href(",
    "set_pathname(",
    "set_search(",
    "set_protocol(",
    "set_host(",
    "set_hostname(",
    "push_state_with_url(",
    "location.replace(",
    "location().replace(",
    // Sources, markup and script.
    "set_src(",
    "set_srcdoc(",
    "set_inner_html(",
    "set_outer_html(",
    "insert_adjacent_html(",
    "set_attribute(",
    "post_message(",
    "set_onmessage(",
];

#[test]
fn every_rune_link_target_comes_from_the_same_origin_helper() {
    for (path, text) in client_rust_sources() {
        let expected = usize::from(path == "rune/src/links.rs");
        assert_eq!(
            href_calls(&text),
            expected,
            "{path}: a link target given to Rune must come from links::link_to"
        );
        if path.starts_with("rune/src/") {
            assert_eq!(
                word_count(&text, "Link"),
                0,
                "{path}: Rune text-run links are not used"
            );
        }
    }
}

#[test]
fn rust_writes_the_page_location_only_at_the_guarded_sites() {
    let sources = client_rust_sources();
    for (path, text) in &sources {
        for token in BANNED_RUST {
            assert!(
                !text.contains(token),
                "{path}: `{token}` reaches a browser sink"
            );
        }
        for (site, token, _) in GUARDED_RUST_SITES {
            if path != site {
                assert!(
                    !text.contains(token),
                    "{path}: `{token}` is only written at its guarded site in {site}"
                );
            }
        }
    }
    for (site, token, count) in GUARDED_RUST_SITES {
        let (_, text) = sources
            .iter()
            .find(|(path, _)| path == site)
            .unwrap_or_else(|| panic!("{site} is scanned"));
        assert_eq!(
            text.matches(token).count(),
            count,
            "{site}: `{token}` appears a reviewed number of times"
        );
    }
    let (_, web) = sources
        .iter()
        .find(|(path, _)| path == "runtime/src/platform/web.rs")
        .expect("the web platform is scanned");
    let arm = web
        .find("RyeOsEffectKind::OpenUrl { url } =>")
        .expect("the web adapter handles OpenUrl");
    let guard = web[arm..]
        .find("require_external_url(&url)?")
        .expect("OpenUrl checks the scheme");
    let open = web[arm..]
        .find("open_with_url")
        .expect("OpenUrl opens the URL");
    assert!(guard < open, "OpenUrl checks the scheme before it opens");
}

/// The sites that build a command a person copies into a terminal: file,
/// token, and how many times it may appear there.
const COPY_COMMAND_SITES: [(&str, &str, usize); 1] = [
    // The consent command: fixed words, then a name the shared bundle-name
    // rule admits, then the daemon's hex digest.
    ("base/src/ui/view_model.rs", "\"ryeos ui consent ", 1),
];

#[test]
fn a_copied_command_is_built_only_at_its_guarded_site_from_checked_values() {
    let sources = client_rust_sources();
    for (path, text) in &sources {
        for (site, token, _) in COPY_COMMAND_SITES {
            if path != site {
                assert!(
                    !text.contains(token),
                    "{path}: `{token}` builds a copied command outside {site}"
                );
            }
        }
    }
    for (site, token, count) in COPY_COMMAND_SITES {
        let (_, text) = sources
            .iter()
            .find(|(path, _)| path == site)
            .unwrap_or_else(|| panic!("{site} is scanned"));
        assert_eq!(
            text.matches(token).count(),
            count,
            "{site}: `{token}` appears a reviewed number of times"
        );
    }
    let (_, view_model) = sources
        .iter()
        .find(|(path, _)| path == "base/src/ui/view_model.rs")
        .expect("the view model is scanned");
    let builder = view_model
        .find("pub fn consent_command(")
        .expect("the consent command has one builder");
    let body = &view_model[builder..];
    let checked = body
        .find("crate::bundle_name::validate_bundle_name(bundle)")
        .expect("the builder checks the bundle name with the shared rule");
    let built = body
        .find("{CONSENT_COMMAND_PREFIX}{bundle} --confirm {consent_digest}")
        .expect("the builder writes only the name and the digest");
    assert!(checked < built, "the name is checked before it is written");
}

/// JavaScript APIs that interpret markup or script, or open a channel to
/// another document.
const BANNED_JS: [&str; 9] = [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "srcdoc",
    "postMessage",
    "onmessage",
];

/// A message listener, matched with whitespace removed.
const BANNED_JS_LISTENERS: [&str; 3] = [
    "addEventListener('message'",
    "addEventListener(\"message\"",
    "addEventListener(`message`",
];

/// Reviewed occurrences of a banned token in shipped JavaScript: the file, a
/// prefix of the trimmed line, how many lines carry it, and why it is safe.
const JS_EXCEPTIONS: [(&str, &str, usize, &str); 4] = [
    (
        "rune/pkg/ryeos_rune.js",
        "__wbg_postMessage_",
        2,
        "wasm-bindgen import shim name for web-sys `postMessage`; no application caller",
    ),
    (
        "rune/pkg/ryeos_rune.js",
        "getObject(arg0).postMessage(getObject(arg1)",
        2,
        "wasm-bindgen shim body: the windowing library posts to its own MessageChannel port \
         and timer worker, never to another document",
    ),
    (
        "rune/pkg/ryeos_rune.js",
        "__wbg_set_onmessage_",
        1,
        "wasm-bindgen import shim name for web-sys `set_onmessage`; no application listener",
    ),
    (
        "rune/pkg/ryeos_rune.js",
        "getObject(arg0).onmessage = getObject(arg1);",
        1,
        "wasm-bindgen shim body: the windowing library listens on its own MessageChannel \
         port, never on the window",
    ),
];

fn shipped_js() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for dir in ["rune/pkg", "rune/web"] {
        let mut entries: Vec<_> = fs::read_dir(clients_root().join(dir))
            .unwrap_or_else(|error| panic!("read {dir}: {error}"))
            .map(|entry| entry.expect("directory entry").path())
            .filter(|path| {
                matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("js" | "html")
                )
            })
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy();
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            out.push((format!("{dir}/{name}"), text));
        }
    }
    assert!(
        out.iter().any(|(path, _)| path == "rune/pkg/ryeos_rune.js")
            && out.iter().any(|(path, _)| path == "rune/web/ryeos_boot.js"),
        "the scan did not reach the shipped JavaScript"
    );
    out
}

#[test]
fn shipped_javascript_uses_no_markup_script_or_message_sinks() {
    let mut excused = [0usize; JS_EXCEPTIONS.len()];
    for (path, text) in shipped_js() {
        for (number, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            let squeezed: String = line.chars().filter(|ch| !ch.is_whitespace()).collect();
            let hits: Vec<&str> = BANNED_JS
                .iter()
                .filter(|token| line.contains(**token))
                .chain(
                    BANNED_JS_LISTENERS
                        .iter()
                        .filter(|token| squeezed.contains(**token)),
                )
                .copied()
                .collect();
            if hits.is_empty() {
                continue;
            }
            let exception = JS_EXCEPTIONS
                .iter()
                .position(|(file, prefix, _, _)| *file == path && trimmed.starts_with(prefix));
            match exception {
                Some(index) => excused[index] += 1,
                None => panic!(
                    "{path}:{}: `{}` is a browser sink; review it before listing it as an exception",
                    number + 1,
                    hits.join("`, `")
                ),
            }
        }
    }
    for ((file, prefix, count, reason), found) in JS_EXCEPTIONS.iter().zip(excused) {
        assert_eq!(
            found, *count,
            "{file}: lines starting `{prefix}` ({reason}) changed in number; review them again"
        );
    }
}
