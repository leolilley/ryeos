//! The terminal tone palette every text client draws with: one colour and one
//! glyph per view-model tone, plus the muted ink for secondary text.
//!
//! Colours are the terminal's own named ANSI indices, never fixed RGB, so the
//! output follows however the operator's terminal is themed. The view model
//! says what a row means (its tone); this table says how a terminal shows it.
//! Muted is emphasis, not meaning, so it is an ink here and not a tone.

use crate::ui::view_model::RyeOsTone;

/// Tone `good`: green.
pub const GOOD_INDEX: u8 = 2;
/// Tone `warn`: yellow.
pub const WARN_INDEX: u8 = 3;
/// Tone `danger`: red.
pub const DANGER_INDEX: u8 = 1;
/// Tone `accent`: bright yellow, the nearest named colour to an accent.
pub const ACCENT_INDEX: u8 = 11;
/// Secondary text: bright black.
pub const MUTED_INDEX: u8 = 8;

/// The named colour a tone draws in. `None` keeps the terminal's default ink.
pub const fn tone_index(tone: RyeOsTone) -> Option<u8> {
    match tone {
        RyeOsTone::Good => Some(GOOD_INDEX),
        RyeOsTone::Warn => Some(WARN_INDEX),
        RyeOsTone::Danger => Some(DANGER_INDEX),
        RyeOsTone::Accent => Some(ACCENT_INDEX),
        RyeOsTone::Neutral => None,
    }
}

/// The glyph that marks a tone. `unicode: false` gives the plain-ASCII form for
/// terminals that cannot draw the symbols.
pub const fn tone_glyph(tone: RyeOsTone, unicode: bool) -> &'static str {
    match (tone, unicode) {
        (RyeOsTone::Good, true) => "✓",
        (RyeOsTone::Warn, true) => "!",
        (RyeOsTone::Danger, true) => "✗",
        (RyeOsTone::Accent, true) => "›",
        (RyeOsTone::Neutral, true) => "•",
        (RyeOsTone::Good, false) => "OK",
        (RyeOsTone::Warn, false) => "WARN",
        (RyeOsTone::Danger, false) => "ERROR",
        (RyeOsTone::Accent, false) => "..",
        (RyeOsTone::Neutral, false) => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TONES: [RyeOsTone; 5] = [
        RyeOsTone::Good,
        RyeOsTone::Warn,
        RyeOsTone::Danger,
        RyeOsTone::Accent,
        RyeOsTone::Neutral,
    ];

    #[test]
    fn tones_take_named_terminal_colours_and_neutral_keeps_the_default_ink() {
        assert_eq!(tone_index(RyeOsTone::Good), Some(2));
        assert_eq!(tone_index(RyeOsTone::Warn), Some(3));
        assert_eq!(tone_index(RyeOsTone::Danger), Some(1));
        assert_eq!(tone_index(RyeOsTone::Accent), Some(11));
        assert_eq!(tone_index(RyeOsTone::Neutral), None);
        assert_eq!(MUTED_INDEX, 8);
    }

    #[test]
    fn every_tone_has_a_distinct_glyph_in_each_form() {
        for unicode in [true, false] {
            let glyphs: std::collections::BTreeSet<_> = TONES
                .iter()
                .map(|tone| tone_glyph(*tone, unicode))
                .collect();
            assert_eq!(glyphs.len(), TONES.len());
        }
    }

    #[test]
    fn ascii_glyphs_are_plain_ascii() {
        for tone in TONES {
            assert!(tone_glyph(tone, false).is_ascii());
        }
    }
}
