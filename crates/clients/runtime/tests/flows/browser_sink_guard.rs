//! The browser sinks a bundle's view could reach, guarded by reading the
//! shipped client sources: nothing that turns a string into markup, script or a
//! message channel appears in them, every place that moves the page's address
//! or opens a window is one of the reviewed sites below, and the only event
//! listeners are the two the web platform installs. A new sink fails this test
//! until it is reviewed and named here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Calls and properties that turn a string into markup, script or a message
/// channel. The shell's single `postMessage` that hands the web layer its port,
/// and its listener on its own end of that port, are added to the allowances
/// below when they exist; none exists today.
const BANNED: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "Function(",
    "Function::new",
    "js_sys::eval",
    "srcdoc",
    "postMessage",
    "post_message",
    "set_inner_html",
    "set_outer_html",
    "insert_adjacent_html",
    "set_srcdoc",
    "set_onmessage",
    "onmessage",
];

/// Where the page's address moves or a window opens, with how many times each
/// appears in which file. Every one is guarded where it stands: `open_with_url`
/// behind the external-address allowlist, `.assign(` behind the same-origin and
/// launch-path check, `replace_state_with_url` and `set_hash` change no
/// document.
const SINKS: &[(&str, &str, usize)] = &[
    ("clients/runtime/src/platform/web.rs", ".assign(", 1),
    ("clients/runtime/src/platform/web.rs", "open_with_url", 1),
    (
        "clients/runtime/src/platform/web.rs",
        "replace_state_with_url",
        1,
    ),
    ("clients/runtime/src/platform/web.rs", ".set_hash(", 1),
];

/// Assignments to an address or source that no site may add without review.
const UNREVIEWED_SINKS: &[&str] = &[
    ".set_href(",
    ".set_src(",
    ".set_location",
    "location.href =",
    "location.href=",
    "window.location =",
    ".src =",
    ".href =",
    // Attribute writes that set an address or source, and the spellings that
    // move the page or open a window other than the reviewed ones. Calls whose
    // names are shared with ordinary string and writer methods (`.replace(`,
    // `.write(`) are matched only in the forms that reach the browser; a
    // sink spelled through a bound variable is caught by `.set_href(`-style
    // tokens above or by the web-sys feature list a reviewer reads with it.
    ".set_attribute(",
    "setAttribute(",
    "window.open(",
    "location.replace(",
    "location().replace(",
    ".writeln(",
    ".document().write(",
];

/// The events the web platform listens for, by file.
const LISTENERS: &[(&str, &[&str])] = &[(
    "clients/runtime/src/platform/web.rs",
    &["beforeunload", "hashchange"],
)];

struct Source {
    /// Path under `crates/`, with forward slashes.
    path: String,
    text: String,
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn walk(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// The shipped client sources: every Rust file under a client crate's `src`
/// (test modules kept in their own files excluded), and the web page and boot
/// script the browser loads.
fn shipped_sources() -> Vec<Source> {
    let crates = crates_dir();
    let mut files = Vec::new();
    for client in std::fs::read_dir(crates.join("clients")).unwrap() {
        let client = client.unwrap().path();
        walk(&client.join("src"), &mut files);
    }
    walk(&crates.join("clients/rune/web"), &mut files);
    files
        .into_iter()
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            let shipped_kind = matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("rs" | "js" | "html")
            );
            shipped_kind
                && name != "tests.rs"
                && !name.ends_with("_tests.rs")
                && !path.components().any(|c| c.as_os_str() == "fonts")
        })
        .map(|path| Source {
            path: path
                .strip_prefix(&crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/"),
            text: std::fs::read_to_string(&path).unwrap(),
        })
        .collect()
}

/// The lines of `text` that are code: comment-only lines are dropped, so a
/// sentence about `innerHTML` is not a use of it.
fn code_lines(text: &str) -> Vec<(usize, &str)> {
    // A line starting with `*` is a comment only inside a `/* ... */` block;
    // elsewhere it is code, such as an assignment through a dereference.
    let mut in_block = false;
    let mut lines = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if in_block {
            if trimmed.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("/*") {
            match trimmed.split_once("*/") {
                // Code after a one-line block comment is code.
                Some((_, rest)) if !rest.trim().is_empty() => {
                    lines.push((index + 1, &trimmed[trimmed.len() - rest.len()..]));
                }
                Some(_) => {}
                None => in_block = true,
            }
            continue;
        }
        lines.push((index + 1, line));
    }
    lines
}

/// `(line, token)` for each banned token in the code of `text`.
fn banned_hits(text: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (line, code) in code_lines(text) {
        for token in BANNED {
            if code.contains(token) {
                hits.push((line, *token));
            }
        }
    }
    hits
}

/// The event names `text` registers a listener for, in order. A listener whose
/// event name is not a string literal right after the call is reported as
/// `?`, so it cannot hide.
fn listener_events(text: &str) -> Vec<String> {
    let mut events = Vec::new();
    for (_, code) in code_lines(text) {
        for call in ["add_event_listener", "addEventListener"] {
            let mut rest = code;
            while let Some(at) = rest.find(call) {
                rest = &rest[at + call.len()..];
                let after = rest
                    .trim_start_matches(|c: char| c.is_alphanumeric() || c == '_')
                    .trim_start_matches('(')
                    .trim_start();
                let event = after
                    .strip_prefix(['"', '\''])
                    .and_then(|quoted| quoted.split(['"', '\'']).next())
                    .unwrap_or("?");
                events.push(event.to_owned());
            }
        }
    }
    events
}

/// How many times `token` appears in the code of `text`.
fn count(text: &str, token: &str) -> usize {
    code_lines(text)
        .iter()
        .map(|(_, code)| code.matches(token).count())
        .sum()
}

/// The reviewed sinks `sources` do not match: a count that differs, or a sink
/// token in a file the table does not name.
fn sink_mismatches(sources: &[Source]) -> Vec<String> {
    let mut found: BTreeMap<(String, &str), usize> = BTreeMap::new();
    let tokens: Vec<&str> = SINKS.iter().map(|(_, token, _)| *token).collect();
    for source in sources {
        for token in tokens.iter().chain(UNREVIEWED_SINKS) {
            let n = count(&source.text, token);
            if n > 0 {
                found.insert((source.path.clone(), token), n);
            }
        }
    }
    let mut problems = Vec::new();
    for ((path, token), n) in &found {
        let expected = SINKS
            .iter()
            .find(|(p, t, _)| p == path && t == token)
            .map_or(0, |(_, _, n)| *n);
        if expected != *n {
            problems.push(format!(
                "{path}: `{token}` appears {n} times, reviewed {expected}"
            ));
        }
    }
    for (path, token, expected) in SINKS {
        if !found.contains_key(&(path.to_string(), *token)) {
            problems.push(format!(
                "{path}: `{token}` reviewed {expected} times, found none"
            ));
        }
    }
    problems
}

fn listener_mismatches(sources: &[Source]) -> Vec<String> {
    let mut problems = Vec::new();
    for source in sources {
        let mut events = listener_events(&source.text);
        events.sort();
        let expected: Vec<String> = LISTENERS
            .iter()
            .find(|(path, _)| *path == source.path)
            .map(|(_, events)| events.iter().map(|e| (*e).to_owned()).collect())
            .unwrap_or_default();
        if events != expected {
            problems.push(format!(
                "{}: listeners {events:?}, reviewed {expected:?}",
                source.path
            ));
        }
    }
    problems
}

#[test]
fn the_shipped_client_sources_hold_no_markup_script_or_message_sink() {
    let sources = shipped_sources();
    assert!(
        sources.len() > 50,
        "the scan found only {} sources",
        sources.len()
    );
    assert!(
        sources
            .iter()
            .any(|s| s.path.ends_with("rune/web/ryeos_boot.js")),
        "the boot script is scanned"
    );
    let mut hits = Vec::new();
    for source in &sources {
        for (line, token) in banned_hits(&source.text) {
            hits.push(format!("{}:{line}: `{token}`", source.path));
        }
    }
    assert!(
        hits.is_empty(),
        "banned browser sinks:\n{}",
        hits.join("\n")
    );
}

#[test]
fn every_place_the_address_moves_or_a_window_opens_is_a_reviewed_site() {
    let problems = sink_mismatches(&shipped_sources());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_only_event_listeners_are_the_reviewed_ones_and_none_listens_for_messages() {
    let problems = listener_mismatches(&shipped_sources());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

fn planted(text: &str) -> Vec<Source> {
    vec![Source {
        path: "clients/runtime/src/platform/web.rs".to_owned(),
        text: text.to_owned(),
    }]
}

#[test]
fn each_banned_sink_is_seen_when_planted() {
    for token in BANNED {
        let hits = banned_hits(&format!("fn f() {{\n    let _ = x.{token};\n}}\n"));
        // A token that contains another (`set_srcdoc`, `srcdoc`) is seen once
        // for each, always on the planted line.
        assert!(hits.contains(&(2, *token)), "{token} is not seen: {hits:?}");
        assert!(hits.iter().all(|(line, _)| *line == 2), "{hits:?}");
    }
    // A comment about a sink is not a use of it.
    assert!(banned_hits("// innerHTML is never used\n/// postMessage neither\n").is_empty());
}

#[test]
fn a_message_listener_is_seen_in_both_spellings() {
    let rust = listener_events("w.add_event_listener_with_callback(\"message\", cb);");
    assert_eq!(rust, ["message"]);
    let js = listener_events("window.addEventListener('message', handler);");
    assert_eq!(js, ["message"]);
    let computed = listener_events("w.add_event_listener_with_callback(name, cb);");
    assert_eq!(computed, ["?"]);
    let mismatch = listener_mismatches(&planted(
        "w.add_event_listener_with_callback(\"message\", cb);",
    ));
    assert_eq!(mismatch.len(), 1, "{mismatch:?}");
}

#[test]
fn a_new_href_src_or_location_assignment_is_seen_when_planted() {
    for token in UNREVIEWED_SINKS {
        let problems = sink_mismatches(&planted(&format!("fn f() {{ a{token} b; }}\n")));
        assert!(
            problems.iter().any(|p| p.contains(token)),
            "{token} is not seen: {problems:?}"
        );
    }
    // `open_with_url` also matches the `_and_target` spelling, so a second
    // window open in either form is a new site.
    let problems = sink_mismatches(&planted(
        "l.assign(&a);\nw.open_with_url(u);\nw.open_with_url_and_target(u, t);\ns.replace_state_with_url(a);\nh.set_hash(x);\n",
    ));
    assert_eq!(problems.len(), 1, "{problems:?}");
    // A second `.assign(` beside the reviewed one is a new site.
    let problems = sink_mismatches(&planted(
        "l.assign(&a);\nw.open_with_url(u);\ns.replace_state_with_url(a);\nh.set_hash(x);\nm.assign(&b);\n",
    ));
    assert_eq!(problems.len(), 1, "{problems:?}");
}

#[test]
fn a_star_line_is_a_comment_only_inside_a_block_comment() {
    // A deref assignment is code and its sink is seen.
    let hits = banned_hits("fn f() {\n    *x.innerHTML = 1;\n}\n");
    assert_eq!(hits, [(2, "innerHTML")]);
    // Inside a block comment, starred lines are prose.
    let prose =
        "/*\n * innerHTML is never used\n * eval( neither\n */\nfn f() {}\n/* postMessage */\n";
    assert!(banned_hits(prose).is_empty(), "{:?}", banned_hits(prose));
    // Code after the block is code again.
    let after = "/*\n * note\n */\nlet _ = x.eval(y);\n";
    assert_eq!(banned_hits(after), [(4, "eval(")]);
}

#[test]
fn attribute_writes_and_other_ways_to_move_or_open_are_seen_when_planted() {
    for planted_code in [
        "e.set_attribute(\"href\", &u);",
        "e.set_attribute(\"src\", &u);",
        "e.setAttribute('href', u);",
        "window.open(u);",
        "window.location.replace(u);",
        "w.location().replace(&u);",
        "d.writeln(&a);",
        "w.document().write(&a);",
    ] {
        let problems = sink_mismatches(&planted(&format!("fn f() {{ {planted_code} }}\n")));
        assert!(!problems.is_empty(), "{planted_code} is not seen");
    }
}

#[test]
fn code_after_a_one_line_block_comment_is_code() {
    let hits = banned_hits("/* note */ x.innerHTML = y;\n/* only a note */\n");
    assert_eq!(hits, [(1, "innerHTML")]);
}

/// Every link a view carries is built by the one same-origin helper: the
/// helper is defined once, called once, and the only `.href(` that attaches an
/// address to a view takes the address that call produced.
#[test]
fn every_href_a_view_carries_comes_from_the_one_same_origin_helper() {
    let sources = shipped_sources();
    let calls = |token: &str| -> BTreeMap<String, usize> {
        sources
            .iter()
            .filter_map(|source| {
                let n = count(&source.text, token);
                (n > 0).then(|| (source.path.clone(), n))
            })
            .collect()
    };
    // Defined once in the web platform, called once, from the boot `link`.
    assert_eq!(
        calls("fn same_origin_url("),
        BTreeMap::from([("clients/runtime/src/platform/web.rs".to_owned(), 1)])
    );
    assert_eq!(
        calls(".same_origin_url("),
        BTreeMap::from([("clients/rune/src/boot.rs".to_owned(), 1)])
    );
    // The only place a view takes an address is the shell's one `.href(`, and
    // the value it takes is the `link` the boot built with the helper.
    // `.href()` with no argument reads the page's address; only a call that
    // takes one attaches an address to a view.
    let mut attaching = calls(".href(");
    for (path, reads) in calls(".href()") {
        let n = attaching.get_mut(&path).unwrap();
        *n -= reads;
        if *n == 0 {
            attaching.remove(&path);
        }
    }
    assert_eq!(
        attaching,
        BTreeMap::from([("clients/rune/src/shell.rs".to_owned(), 1)])
    );
    let boot = sources
        .iter()
        .find(|source| source.path == "clients/rune/src/boot.rs")
        .unwrap();
    assert_eq!(count(&boot.text, "self.link("), 1);
    let shell = sources
        .iter()
        .find(|source| source.path == "clients/rune/src/shell.rs")
        .unwrap();
    assert!(
        shell.text.contains(".href(url.to_owned())")
            && shell.text.contains("if let Some(url) = link"),
        "the shell's href must take the offered link and nothing else"
    );
}

#[test]
fn a_second_helper_call_or_href_is_seen_when_planted() {
    let two = "fn f() { a.same_origin_url(p); b.same_origin_url(q); }\n";
    assert_eq!(count(two, ".same_origin_url("), 2);
    assert_eq!(count("x.href(u); y.href(v);\n", ".href("), 2);
}
