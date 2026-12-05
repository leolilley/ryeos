//! The name a listing shows for an item, computed from the item's own kind
//! declaration (`display_name` in its signed kind schema).
//!
//! Three mechanical sources, tried in order: an authored top-level key of the
//! item's document, the first level-one heading of a markdown body, and the
//! leaf of the bare id. A name read from an item is shown only when the
//! caller has judged the item trusted; every other item, and every item of a
//! kind that declares nothing, is named by its bare id. The result is plain
//! text with control and invisible formatting characters removed, never
//! markup.

use serde_json::Value;

use crate::contracts::SignatureEnvelope;
use crate::kind_registry::DisplayNameDecl;

/// Where a name came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    Authored,
    Heading,
    Derived,
}

impl NameSource {
    /// The wire spelling of this source.
    pub fn as_str(self) -> &'static str {
        match self {
            NameSource::Authored => "authored",
            NameSource::Heading => "heading",
            NameSource::Derived => "derived",
        }
    }
}

/// The name and its source for one item. `trusted` is the reader's own trust
/// judgement of the item. `read` returns the item's whole source and is
/// called only when a name may be read from it; `parse` parses that source
/// with the kind's parser and is called only when an authored key occurs in
/// the text. A read or parse failure yields the derived name.
pub fn display_name(
    declared: Option<&DisplayNameDecl>,
    bare_id: &str,
    trusted: bool,
    envelope: Option<&SignatureEnvelope>,
    read: impl FnOnce() -> Option<String>,
    parse: impl FnOnce(&str) -> Option<Value>,
) -> (String, NameSource) {
    if let Some(declared) = declared
        && trusted
        && let Some(source) = read()
    {
        // A parse can launch the kind's parser, so it runs only when one of
        // the keys appears literally in the text. A key spelled only with
        // escapes is missed, and the item shows its derived name.
        if declared
            .authored
            .iter()
            .any(|key| source.contains(key.as_str()))
            && let Some(Value::Object(document)) = parse(&source)
        {
            for key in &declared.authored {
                if let Some(Value::String(text)) = document.get(key)
                    && let Some(name) = sanitise(text, declared.max_chars)
                {
                    return (name, NameSource::Authored);
                }
            }
        }
        if declared.heading
            && let Some(name) = heading(&source, envelope, declared)
        {
            return (name, NameSource::Heading);
        }
    }
    (derive(bare_id), NameSource::Derived)
}

fn heading(
    source: &str,
    envelope: Option<&SignatureEnvelope>,
    declared: &DisplayNameDecl,
) -> Option<String> {
    let stripped;
    let source = match envelope {
        Some(envelope) => {
            stripped = lillux::signature::strip_signature_lines_with_envelope(
                source,
                &envelope.prefix,
                envelope.suffix.as_deref(),
            );
            stripped.as_str()
        }
        None => source,
    };
    let body = after_frontmatter(source);
    let mut end = body.len().min(declared.heading_scan_bytes);
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    let mut fenced = false;
    for line in body[..end].lines() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if !fenced
            && let Some(text) = line.strip_prefix("# ")
            && let Some(name) = sanitise(text, declared.max_chars)
        {
            return Some(name);
        }
    }
    None
}

/// The text after a leading `---` frontmatter block, or all of it when there
/// is none.
fn after_frontmatter(source: &str) -> &str {
    let Some(rest) = source
        .strip_prefix("---\n")
        .or_else(|| source.strip_prefix("---\r\n"))
    else {
        return source;
    };
    let mut offset = 0;
    for segment in rest.split_inclusive('\n') {
        offset += segment.len();
        if segment.trim_end() == "---" {
            return &rest[offset..];
        }
    }
    source
}

/// Control characters and invisible formatting characters (bidirectional
/// overrides and isolates, zero-width characters, the byte-order mark)
/// dropped, so a name cannot reorder or hide what it shows; whitespace runs
/// collapsed to one space, ends trimmed, and the result cut to `max_chars`
/// characters. `None` when nothing is left.
fn sanitise(text: &str, max_chars: usize) -> Option<String> {
    let spaced: String = text
        .chars()
        .filter_map(|c| {
            if is_invisible_format(c) {
                None
            } else if c.is_whitespace() {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let collapsed = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    let capped: String = collapsed.chars().take(max_chars).collect();
    let capped = capped.trim_end().to_string();
    (!capped.is_empty()).then_some(capped)
}

fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// The leaf of the bare id with `-` and `_` as spaces.
pub fn derive(bare_id: &str) -> String {
    bare_id
        .rsplit_once('/')
        .map(|(_, leaf)| leaf)
        .unwrap_or(bare_id)
        .replace(['-', '_'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(authored: &[&str], heading: bool) -> DisplayNameDecl {
        DisplayNameDecl {
            authored: authored.iter().map(|key| (*key).to_owned()).collect(),
            heading,
            heading_scan_bytes: 65536,
            max_chars: 20,
        }
    }

    fn parse_yaml(text: &str) -> Option<Value> {
        serde_yaml::from_str::<Value>(text).ok()
    }

    #[test]
    fn a_trusted_item_shows_its_authored_name() {
        let rule = declared(&["title"], false);
        let (name, source) = display_name(
            Some(&rule),
            "ryeos/ui/base",
            true,
            None,
            || Some("title: The Base\n".into()),
            parse_yaml,
        );
        assert_eq!((name.as_str(), source), ("The Base", NameSource::Authored));
    }

    #[test]
    fn an_untrusted_item_is_named_by_its_bare_id_without_being_read() {
        let rule = declared(&["title"], true);
        let (name, source) = display_name(
            Some(&rule),
            "ryeos/ui/my-base_view",
            false,
            None,
            || panic!("an untrusted item is never read for its name"),
            |_| panic!("an untrusted item is never parsed"),
        );
        assert_eq!(
            (name.as_str(), source),
            ("my base view", NameSource::Derived)
        );
    }

    #[test]
    fn a_kind_that_declares_nothing_names_by_bare_id() {
        let (name, source) = display_name(
            None,
            "a/b/leaf",
            true,
            None,
            || panic!("nothing is read"),
            |_| panic!("nothing is parsed"),
        );
        assert_eq!((name.as_str(), source), ("leaf", NameSource::Derived));
    }

    #[test]
    fn the_parser_runs_only_when_an_authored_key_occurs() {
        let rule = declared(&["title"], false);
        let (_, source) = display_name(
            Some(&rule),
            "x/y",
            true,
            None,
            || Some("name: other\n".into()),
            |_| panic!("no authored key occurs, so the parser is not launched"),
        );
        assert_eq!(source, NameSource::Derived);
    }

    #[test]
    fn a_heading_outside_a_fence_and_after_frontmatter_names_a_markdown_item() {
        let rule = declared(&[], true);
        let text = "---\nversion: 1\n---\n```\n# not this\n```\n# The Heading\nbody\n";
        let (name, source) = display_name(
            Some(&rule),
            "k/n",
            true,
            None,
            || Some(text.into()),
            |_| None,
        );
        assert_eq!(
            (name.as_str(), source),
            ("The Heading", NameSource::Heading)
        );
    }

    #[test]
    fn control_and_invisible_characters_are_removed_and_length_is_capped() {
        let rule = declared(&["title"], false);
        let (name, _) = display_name(
            Some(&rule),
            "x/y",
            true,
            None,
            || Some("title: \"A\\u202Eb\\u0007c   d e f g h i j k l m n o p\"\n".into()),
            parse_yaml,
        );
        assert_eq!(name, "Abc d e f g h i j k");
        assert!(name.chars().count() <= 20);
    }
}
