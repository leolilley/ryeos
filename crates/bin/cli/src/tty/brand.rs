//! The ryeos wordmark: full and compact, each with a plain-ASCII form. The art
//! is fixed text; this module only chooses the form that fits the terminal and
//! inks it: solid strokes in the accent, the dust around them muted.

use super::capabilities::TerminalCapabilities;
use super::theme::{self, Tone};

const WORDMARK: &str = include_str!("../../assets/brand/ryeos-wordmark.txt");
const WORDMARK_COMPACT: &str = include_str!("../../assets/brand/ryeos-wordmark-compact.txt");
const WORDMARK_ASCII: &str = include_str!("../../assets/brand/ryeos-wordmark-ascii.txt");
const WORDMARK_COMPACT_ASCII: &str =
    include_str!("../../assets/brand/ryeos-wordmark-compact-ascii.txt");

/// The brand mark that leads a screen title.
pub(super) fn mark(unicode: bool) -> &'static str {
    if unicode { "◆" } else { "*" }
}

/// Columns the wordmark is indented by.
pub(super) const INDENT: usize = 2;

/// Dust characters: drawn muted so they read as texture, not letterform.
const UNICODE_DUST: &[char] = &['·', '▪'];
const ASCII_DUST: &[char] = &['.', ':'];

fn width_of(art: &str) -> usize {
    art.lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0)
}

/// The art that fits: the full mark when the terminal is wide enough for it,
/// otherwise the compact one; the ASCII forms when the terminal cannot draw the
/// block characters.
fn choose(capabilities: TerminalCapabilities) -> &'static str {
    let (full, compact) = if capabilities.unicode {
        (WORDMARK, WORDMARK_COMPACT)
    } else {
        (WORDMARK_ASCII, WORDMARK_COMPACT_ASCII)
    };
    if capabilities.width >= width_of(full) + INDENT {
        full
    } else {
        compact
    }
}

/// The wordmark as indented lines, inked for the terminal.
pub(super) fn wordmark(capabilities: TerminalCapabilities) -> Vec<String> {
    let dust = if capabilities.unicode {
        UNICODE_DUST
    } else {
        ASCII_DUST
    };
    choose(capabilities)
        .lines()
        .map(|line| {
            // Runs of one kind (stroke or dust) are inked together; the spaces
            // between two kinds stay outside any escape.
            let mut out = " ".repeat(INDENT);
            let mut run = String::new();
            let mut kind: Option<bool> = None;
            let mut spaces = String::new();
            for ch in line.chars() {
                if ch == ' ' {
                    spaces.push(ch);
                    continue;
                }
                let is_dust = dust.contains(&ch);
                if kind == Some(is_dust) {
                    run.push_str(&spaces);
                } else {
                    if let Some(was_dust) = kind {
                        out.push_str(&ink(&run, was_dust, capabilities.color));
                    }
                    run.clear();
                    out.push_str(&spaces);
                    kind = Some(is_dust);
                }
                spaces.clear();
                run.push(ch);
            }
            if let Some(was_dust) = kind {
                out.push_str(&ink(&run, was_dust, capabilities.color));
            }
            out
        })
        .collect()
}

fn ink(run: &str, dust: bool, color: bool) -> String {
    theme::style(run, if dust { Tone::Muted } else { Tone::Accent }, color)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tty::capabilities::HumanOutputMode;

    fn caps(width: usize, unicode: bool, color: bool) -> TerminalCapabilities {
        TerminalCapabilities {
            mode: HumanOutputMode::Tty,
            color,
            unicode,
            width,
        }
    }

    fn plain(lines: &[String]) -> String {
        lines.join("\n")
    }

    #[test]
    fn every_form_is_a_rectangle_of_known_width() {
        for art in [
            WORDMARK,
            WORDMARK_COMPACT,
            WORDMARK_ASCII,
            WORDMARK_COMPACT_ASCII,
        ] {
            assert!(width_of(art) > 0);
            assert!(art.lines().count() >= 5);
        }
        assert!(width_of(WORDMARK_COMPACT) < width_of(WORDMARK));
        assert_eq!(width_of(WORDMARK_ASCII), width_of(WORDMARK));
        assert_eq!(width_of(WORDMARK_COMPACT_ASCII), width_of(WORDMARK_COMPACT));
    }

    #[test]
    fn ascii_forms_are_plain_ascii_and_keep_the_shape() {
        assert!(WORDMARK_ASCII.is_ascii());
        assert!(WORDMARK_COMPACT_ASCII.is_ascii());
        assert_eq!(WORDMARK_ASCII.lines().count(), WORDMARK.lines().count());
        assert_eq!(
            WORDMARK_COMPACT_ASCII.lines().count(),
            WORDMARK_COMPACT.lines().count()
        );
    }

    #[test]
    fn a_wide_terminal_gets_the_full_mark_and_a_narrow_one_the_compact() {
        let full = width_of(WORDMARK) + INDENT;
        assert_eq!(choose(caps(full, true, false)), WORDMARK);
        assert_eq!(choose(caps(full - 1, true, false)), WORDMARK_COMPACT);
        assert_eq!(choose(caps(full, false, false)), WORDMARK_ASCII);
        assert_eq!(choose(caps(40, false, false)), WORDMARK_COMPACT_ASCII);
    }

    #[test]
    fn without_colour_the_art_is_printed_as_drawn() {
        let lines = wordmark(caps(120, true, false));
        let expected: Vec<String> = WORDMARK
            .lines()
            .map(|line| format!("  {line}").trim_end().to_string())
            .collect();
        assert_eq!(lines, expected);
        assert!(!plain(&lines).contains('\x1b'));
    }

    #[test]
    fn with_colour_strokes_take_the_accent_and_dust_is_muted() {
        let text = plain(&wordmark(caps(120, true, true)));
        assert!(text.contains("\x1b[93m"));
        assert!(text.contains("\x1b[90m·"));
        let stripped = strip(&text);
        let expected: Vec<String> = WORDMARK
            .lines()
            .map(|line| format!("  {line}").trim_end().to_string())
            .collect();
        assert_eq!(stripped, expected.join("\n"));
    }

    fn strip(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                for next in chars.by_ref() {
                    if next == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }
}
