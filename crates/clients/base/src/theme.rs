//! The terminal tone palette every text client draws with: one colour and one
//! glyph per view-model tone, plus the muted ink for secondary text.
//!
//! Colours are the terminal's own named ANSI indices, never fixed RGB, so the
//! output follows however the operator's terminal is themed. The view model
//! says what a row means (its tone); this table says how a terminal shows it.
//! Muted is emphasis, not meaning, so it is an ink here and not a tone.

use crate::ui::view_model::RyeosTone;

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
pub const fn tone_index(tone: RyeosTone) -> Option<u8> {
    match tone {
        RyeosTone::Good => Some(GOOD_INDEX),
        RyeosTone::Warn => Some(WARN_INDEX),
        RyeosTone::Danger => Some(DANGER_INDEX),
        RyeosTone::Accent => Some(ACCENT_INDEX),
        RyeosTone::Neutral => None,
    }
}

/// The glyph that marks a tone. `unicode: false` gives the plain-ASCII form for
/// terminals that cannot draw the symbols.
pub const fn tone_glyph(tone: RyeosTone, unicode: bool) -> &'static str {
    match (tone, unicode) {
        (RyeosTone::Good, true) => "✓",
        (RyeosTone::Warn, true) => "!",
        (RyeosTone::Danger, true) => "✗",
        (RyeosTone::Accent, true) => "›",
        (RyeosTone::Neutral, true) => "•",
        (RyeosTone::Good, false) => "OK",
        (RyeosTone::Warn, false) => "WARN",
        (RyeosTone::Danger, false) => "ERROR",
        (RyeosTone::Accent, false) => "..",
        (RyeosTone::Neutral, false) => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TONES: [RyeosTone; 5] = [
        RyeosTone::Good,
        RyeosTone::Warn,
        RyeosTone::Danger,
        RyeosTone::Accent,
        RyeosTone::Neutral,
    ];

    #[test]
    fn tones_take_named_terminal_colours_and_neutral_keeps_the_default_ink() {
        assert_eq!(tone_index(RyeosTone::Good), Some(2));
        assert_eq!(tone_index(RyeosTone::Warn), Some(3));
        assert_eq!(tone_index(RyeosTone::Danger), Some(1));
        assert_eq!(tone_index(RyeosTone::Accent), Some(11));
        assert_eq!(tone_index(RyeosTone::Neutral), None);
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
