//! Finds every call site of a caller check in the workspace's product code:
//! the file, the function that encloses the call and the check called.
//!
//! The walker reads source text with `std::fs` and no parser. It blanks
//! comments, strings and character literals first, so a doc example or a
//! message naming a check is not a site, then tracks the braces: a site is
//! named by the `fn` items whose bodies enclose it, under the `impl` or
//! `trait` block that holds them, so a call inside a closure is named by the
//! function that holds the closure, and a function that ends before the call
//! is never its name. Code under `#[cfg(test)]`, files under a `tests` folder,
//! `tests.rs`, `*_tests.rs` and `test_support` are not product code.
//!
//! A refusal code is searched as a string literal ([`LITERAL_TERMS`]), with
//! only comments blanked. A route item whose `auth` is `none` is a site too,
//! named by its route id ([`route_sites`]).

use std::collections::BTreeMap;
use std::path::Path;

/// The checks searched for, as call text. A term that starts with a name is
/// matched only at a name boundary, and never at its own definition.
pub const TERMS: [&str; 24] = [
    "require_admitted_operator(",
    "require_admitted_operator_or_this_node(",
    "require_local_configured_operator(",
    "ctx.require_owner(",
    "ctx.is_owner(",
    "caller.is_owner(",
    "speaks_for(",
    "speaks_for_in(",
    "operator_authorized(",
    "capability_refusal(",
    "require_operator_key_for_node_files(",
    "admit_signer(",
    ".authorize(",
    "AuthorizationPolicy::Public",
    "running_class_enforces_member_tools(",
    "refuse_member_launch_capability(",
    "member_class_and_ceiling(",
    "judge_membership(",
    "admit_member_launch(",
    "delegated_capabilities(",
    "admit_member_launch_inputs(",
    "admit_member_callback_start(",
    "member_ceilings_hold(",
    "service_gate::judge(",
];

/// Refusal codes that name a kind of caller, searched as string literals: a
/// function that refuses with one is a check whatever it calls.
pub const LITERAL_TERMS: [&str; 1] = ["\"local_operator_required\""];

/// The term of a route item that takes no credential.
pub const ROUTE_TERM: &str = "auth: none";

/// A site's key: the file (repo-relative), the enclosing function and the
/// term. The value is how many calls that function makes.
pub type Sites = BTreeMap<(String, String, String), usize>;

/// Every site under `root/crates`.
pub fn gate_sites(root: &Path) -> Sites {
    let mut files = Vec::new();
    collect_rust(&root.join("crates"), &mut files);
    files.sort();
    let mut sites = Sites::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).unwrap();
        for (function, term) in sites_in(&source) {
            *sites
                .entry((relative.clone(), function, term.to_owned()))
                .or_default() += 1;
        }
    }
    sites.extend(route_sites(root));
    sites
}

/// Every route item under `root/bundles/*/.ryeos/node/routes` whose `auth`
/// is `none`, keyed by its file and route id.
pub fn route_sites(root: &Path) -> Sites {
    let mut sites = Sites::new();
    let Ok(bundles) = std::fs::read_dir(root.join("bundles")) else {
        return sites;
    };
    let mut files = Vec::new();
    for bundle in bundles.flatten() {
        collect_yaml(&bundle.path().join(".ryeos/node/routes"), &mut files);
    }
    files.sort();
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let top = |key: &str| {
            source.lines().find_map(|line| {
                line.strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(|value| value.trim().to_owned())
            })
        };
        if top("auth").as_deref() != Some("none") {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let id = top("id").unwrap_or_else(|| "<no id>".to_owned());
        sites.insert((relative, id, ROUTE_TERM.to_owned()), 1);
    }
    sites
}

fn collect_yaml(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_yaml(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "yaml") {
            out.push(path);
        }
    }
}

fn collect_rust(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if !matches!(
                name.as_str(),
                "tests" | "target" | "benches" | "examples" | "test_support"
            ) {
                collect_rust(&path, out);
            }
        } else if name.ends_with(".rs")
            && name != "tests.rs"
            && !name.ends_with("_tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

/// The sites in one file's source: each call's enclosing function and term.
pub fn sites_in(source: &str) -> Vec<(String, &'static str)> {
    let text = blank_literals(source.as_bytes(), true);
    let mut hits: Vec<(usize, &'static str)> = Vec::new();
    for term in TERMS {
        let needle = term.as_bytes();
        let mut from = 0;
        while let Some(found) = find(&text[from..], needle) {
            let at = from + found;
            from = at + 1;
            if !term.starts_with('.') && at > 0 && is_ident(text[at - 1]) {
                continue;
            }
            let end = at + needle.len();
            if is_ident(needle[needle.len() - 1]) && end < text.len() && is_ident(text[end]) {
                continue;
            }
            if preceded_by_fn(&text[..at]) {
                continue;
            }
            hits.push((at, term));
        }
    }
    let commented = blank_literals(source.as_bytes(), false);
    for term in LITERAL_TERMS {
        let mut from = 0;
        while let Some(found) = find(&commented[from..], term.as_bytes()) {
            hits.push((from + found, term));
            from += found + 1;
        }
    }
    if hits.is_empty() {
        return Vec::new();
    }
    hits.sort();

    let tokens = tokenize(&text);
    let mut scopes: Vec<Scope> = Vec::new();
    let mut pending_fn: Option<String> = None;
    let mut pending_block: Option<Scope> = None;
    let mut cfg_test = false;
    let mut skip_from: Option<usize> = None;
    let mut out = Vec::new();
    let mut next_hit = 0;
    for (index, &(at, token)) in tokens.iter().enumerate() {
        while next_hit < hits.len() && hits[next_hit].0 <= at {
            if skip_from.is_none() {
                out.push((enclosing(&scopes), hits[next_hit].1));
            }
            next_hit += 1;
        }
        let word = &text[at..at + token];
        match word {
            b"#" if tokens_are(
                &text,
                &tokens[index + 1..],
                &["[", "cfg", "(", "test", ")", "]"],
            ) =>
            {
                cfg_test = true;
            }
            b"{" => {
                if cfg_test && skip_from.is_none() {
                    skip_from = Some(scopes.len());
                }
                cfg_test = false;
                let scope = match (pending_fn.take(), pending_block.take()) {
                    (Some(name), _) => Scope::Fn(name),
                    (None, Some(block)) => block,
                    (None, None) => Scope::Block,
                };
                scopes.push(scope);
            }
            b"}" => {
                scopes.pop();
                if skip_from == Some(scopes.len()) {
                    skip_from = None;
                }
            }
            b";" => {
                pending_fn = None;
                pending_block = None;
                cfg_test = false;
            }
            b"fn" => {
                if let Some(&(name_at, name_len)) = tokens.get(index + 1)
                    && is_ident(text[name_at])
                {
                    pending_fn = Some(
                        String::from_utf8_lossy(&text[name_at..name_at + name_len]).into_owned(),
                    );
                }
            }
            b"impl" | b"trait" if pending_fn.is_none() => {
                let name = block_type_name(&text[at + token..]);
                pending_block = Some(if word == b"impl" {
                    Scope::Impl(name)
                } else {
                    Scope::Trait(name)
                });
            }
            _ => {}
        }
    }
    out
}

enum Scope {
    Fn(String),
    Impl(String),
    Trait(String),
    Block,
}

/// The enclosing function's path: `Type::method`, `outer::inner`, or
/// `<item>` for a call outside any function body.
fn enclosing(scopes: &[Scope]) -> String {
    let mut names: Vec<&str> = Vec::new();
    let mut in_fn = false;
    for scope in scopes {
        match scope {
            Scope::Impl(name) | Scope::Trait(name) => {
                names.clear();
                names.push(name);
            }
            Scope::Fn(name) => {
                names.push(name);
                in_fn = true;
            }
            Scope::Block => {}
        }
    }
    if in_fn {
        names.join("::")
    } else {
        "<item>".to_owned()
    }
}

/// The type an `impl` or `trait` header names: generics dropped, the type
/// after `for` when there is one, its last path segment.
fn block_type_name(rest: &[u8]) -> String {
    let end = rest
        .iter()
        .position(|&byte| byte == b'{' || byte == b';')
        .unwrap_or(rest.len());
    let mut flat = Vec::new();
    let mut depth = 0usize;
    for (index, &byte) in rest[..end].iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' if index > 0 && rest[index - 1] == b'-' => {}
            b'>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => flat.push(byte),
            _ => {}
        }
    }
    let flat = String::from_utf8_lossy(&flat)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let flat = format!(" {flat} ");
    let head = flat.split(" where ").next().unwrap_or("");
    let ty = head.rsplit(" for ").next().unwrap_or(head);
    let path = ty
        .split_whitespace()
        .find(|word| !matches!(*word, "dyn" | "unsafe" | "const" | "mut" | "&" | "&mut"))
        .unwrap_or("?")
        .trim_start_matches('&');
    path.rsplit("::")
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("?")
        .to_owned()
}

fn is_ident(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn preceded_by_fn(before: &[u8]) -> bool {
    let trimmed = before
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map(|end| &before[..=end])
        .unwrap_or(&[]);
    trimmed.ends_with(b"fn")
        && (trimmed.len() == 2 || !is_ident(trimmed[trimmed.len() - 3]))
        && trimmed.len() < before.len()
}

/// Names and the punctuation the scan reads, as (offset, length).
fn tokenize(text: &[u8]) -> Vec<(usize, usize)> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let byte = text[at];
        if is_ident(byte) {
            let start = at;
            while at < text.len() && is_ident(text[at]) {
                at += 1;
            }
            tokens.push((start, at - start));
            continue;
        }
        if matches!(byte, b'{' | b'}' | b';' | b'#' | b'[' | b']' | b'(' | b')') {
            tokens.push((at, 1));
        }
        at += 1;
    }
    tokens
}

fn tokens_are(text: &[u8], tokens: &[(usize, usize)], words: &[&str]) -> bool {
    tokens.len() >= words.len()
        && tokens
            .iter()
            .zip(words)
            .all(|(&(at, len), word)| &text[at..at + len] == word.as_bytes())
}

/// The source with every byte inside a comment, and when `strings` holds
/// every byte inside a string or character literal too (newlines kept),
/// replaced by a space, so offsets are unchanged.
fn blank_literals(source: &[u8], strings: bool) -> Vec<u8> {
    let mut out = source.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to.min(source.len())] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let len = source.len();
    let mut at = 0;
    while at < len {
        let rest = &source[at..];
        let after_ident = at > 0 && is_ident(source[at - 1]);
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .map_or(len, |p| at + p);
            blank(&mut out, at, end);
            at = end;
        } else if rest.starts_with(b"/*") {
            let mut depth = 1;
            let mut end = at + 2;
            while end < len && depth > 0 {
                if source[end..].starts_with(b"/*") {
                    depth += 1;
                    end += 2;
                } else if source[end..].starts_with(b"*/") {
                    depth -= 1;
                    end += 2;
                } else {
                    end += 1;
                }
            }
            blank(&mut out, at, end);
            at = end;
        } else if !after_ident && let Some((open, hashes)) = raw_string_open(rest) {
            let mut close = vec![b'"'];
            close.extend(std::iter::repeat_n(b'#', hashes));
            let body = at + open;
            let end = find(&source[body..], &close).map_or(len, |p| body + p + close.len());
            if strings {
                blank(&mut out, at + 1, end.saturating_sub(1));
            }
            at = end;
        } else if rest[0] == b'"' || (!after_ident && rest.starts_with(b"b\"")) {
            let mut end = at + if rest[0] == b'b' { 2 } else { 1 };
            while end < len && source[end] != b'"' {
                end += if source[end] == b'\\' { 2 } else { 1 };
            }
            if strings {
                blank(&mut out, at + 1, end);
            }
            at = end + 1;
        } else if rest[0] == b'\'' {
            match char_literal_len(rest) {
                Some(width) => {
                    if strings {
                        blank(&mut out, at + 1, at + width - 1);
                    }
                    at += width;
                }
                None => at += 1,
            }
        } else {
            at += 1;
        }
    }
    out
}

/// `r"`, `r#"`, `br##"` and so on: the length of the opener and its hashes.
fn raw_string_open(rest: &[u8]) -> Option<(usize, usize)> {
    let mut at = 0;
    if rest.first() == Some(&b'b') {
        at += 1;
    }
    if rest.get(at) != Some(&b'r') {
        return None;
    }
    at += 1;
    let hashes = rest[at..].iter().take_while(|&&b| b == b'#').count();
    at += hashes;
    (rest.get(at) == Some(&b'"')).then_some((at + 1, hashes))
}

/// The length of a character literal at the start of `rest`, or `None` for a
/// lifetime.
fn char_literal_len(rest: &[u8]) -> Option<usize> {
    if rest.get(1) == Some(&b'\\') {
        let close = rest.iter().skip(3).take(12).position(|&b| b == b'\'')?;
        return Some(close + 4);
    }
    let width = match rest.get(1)? {
        byte if *byte < 0x80 => 1,
        byte if *byte >= 0xf0 => 4,
        byte if *byte >= 0xe0 => 3,
        _ => 2,
    };
    (rest.get(1 + width) == Some(&b'\'')).then_some(width + 2)
}
