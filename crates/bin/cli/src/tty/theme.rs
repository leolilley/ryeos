use std::time::Duration;

use ryeos_client_base::theme as palette;
use ryeos_client_base::ui::view_model::RyeosTone;

pub(super) const SPINNER_TICK_INTERVAL: Duration = Duration::from_millis(100);
// A three-dot arc moving clockwise around the complete eight-dot Braille
// perimeter: 1 → 4 → 5 → 6 → 8 → 7 → 3 → 2.
const UNICODE_SPINNER: &[&str] = &["⠋", "⠙", "⠸", "⢰", "⣠", "⣄", "⡆", "⠇"];
const ASCII_SPINNER: &[&str] = &[".", "o", "O", "o"];

/// The CLI's inks: the five view-model tones under their shared names, plus
/// `Muted` for secondary text. Colours and glyphs come from the shared terminal
/// palette, so a row looks the same here as in the terminal client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Warn,
    Danger,
    Accent,
    Neutral,
    Muted,
}

impl From<RyeosTone> for Tone {
    fn from(tone: RyeosTone) -> Self {
        match tone {
            RyeosTone::Good => Tone::Good,
            RyeosTone::Warn => Tone::Warn,
            RyeosTone::Danger => Tone::Danger,
            RyeosTone::Accent => Tone::Accent,
            RyeosTone::Neutral => Tone::Neutral,
        }
    }
}

impl Tone {
    fn view_tone(self) -> Option<RyeosTone> {
        match self {
            Tone::Good => Some(RyeosTone::Good),
            Tone::Warn => Some(RyeosTone::Warn),
            Tone::Danger => Some(RyeosTone::Danger),
            Tone::Accent => Some(RyeosTone::Accent),
            Tone::Neutral => Some(RyeosTone::Neutral),
            Tone::Muted => None,
        }
    }
}

pub fn glyph(tone: Tone, unicode: bool) -> &'static str {
    palette::tone_glyph(tone.view_tone().unwrap_or(RyeosTone::Neutral), unicode)
}

pub(super) fn spinner(frame: usize, unicode: bool) -> &'static str {
    let frames = if unicode {
        UNICODE_SPINNER
    } else {
        ASCII_SPINNER
    };
    frames[frame % frames.len()]
}

/// Bold in the terminal's own ink, for titles.
pub fn strong(value: &str, color: bool) -> String {
    if !color || value.is_empty() {
        return value.to_string();
    }
    format!("\x1b[1m{value}\x1b[0m")
}

/// SGR foreground for a named terminal colour: 0-7 are 30-37, 8-15 are 90-97.
fn foreground(index: u8) -> u8 {
    if index < 8 {
        30 + index
    } else {
        90 + index - 8
    }
}

pub fn style(value: &str, tone: Tone, color: bool) -> String {
    if !color {
        return value.to_string();
    }
    let index = match tone.view_tone() {
        Some(view_tone) => palette::tone_index(view_tone),
        None => Some(palette::MUTED_INDEX),
    };
    let mut codes = Vec::new();
    if matches!(tone, Tone::Good | Tone::Warn | Tone::Danger) {
        codes.push("1".to_string());
    }
    if let Some(index) = index {
        codes.push(foreground(index).to_string());
    }
    if codes.is_empty() {
        return value.to_string();
    }
    format!("\x1b[{}m{value}\x1b[0m", codes.join(";"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inks_take_the_shared_terminal_palette() {
        assert_eq!(style("x", Tone::Good, true), "\x1b[1;32mx\x1b[0m");
        assert_eq!(style("x", Tone::Warn, true), "\x1b[1;33mx\x1b[0m");
        assert_eq!(style("x", Tone::Danger, true), "\x1b[1;31mx\x1b[0m");
        assert_eq!(style("x", Tone::Accent, true), "\x1b[93mx\x1b[0m");
        assert_eq!(style("x", Tone::Muted, true), "\x1b[90mx\x1b[0m");
        // Neutral is the terminal's own ink: no escape at all.
        assert_eq!(style("x", Tone::Neutral, true), "x");
        for tone in [
            Tone::Good,
            Tone::Warn,
            Tone::Danger,
            Tone::Accent,
            Tone::Neutral,
            Tone::Muted,
        ] {
            assert_eq!(style("x", tone, false), "x");
        }
    }

    #[test]
    fn glyphs_match_the_terminal_client_for_every_view_tone() {
        for tone in [
            RyeosTone::Good,
            RyeosTone::Warn,
            RyeosTone::Danger,
            RyeosTone::Accent,
            RyeosTone::Neutral,
        ] {
            assert_eq!(glyph(tone.into(), true), palette::tone_glyph(tone, true));
            assert_eq!(glyph(tone.into(), false), palette::tone_glyph(tone, false));
        }
        assert_eq!(glyph(Tone::Muted, true), glyph(Tone::Neutral, true));
    }

    #[test]
    fn spinner_advances_in_unicode_and_ascii_modes() {
        assert_ne!(spinner(0, true), spinner(1, true));
        assert_ne!(spinner(0, false), spinner(1, false));
    }

    #[test]
    fn unicode_spinner_orbits_the_complete_braille_perimeter() {
        let perimeter = [
            1 << 0, // dot 1: upper left
            1 << 3, // dot 4: upper right
            1 << 4, // dot 5: middle right
            1 << 5, // dot 6: lower right
            1 << 7, // dot 8: bottom right
            1 << 6, // dot 7: bottom left
            1 << 2, // dot 3: lower left
            1 << 1, // dot 2: middle left
        ];
        for (index, frame) in UNICODE_SPINNER.iter().enumerate() {
            let cell = frame.chars().next().expect("one Braille cell") as u32;
            assert_eq!(frame.chars().count(), 1);
            assert!((0x2800..=0x28ff).contains(&cell));
            let expected = perimeter[(index + perimeter.len() - 1) % perimeter.len()]
                | perimeter[index]
                | perimeter[(index + 1) % perimeter.len()];
            assert_eq!(cell - 0x2800, expected);
        }
    }
}
