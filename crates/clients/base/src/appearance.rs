//! A person's density and text-size preferences.
//!
//! Both are stored with the person's UI config next to the theme and reach the
//! clients through the same `theme_preference` source. They change how much
//! room rows take and how large type is; they never change what anything is
//! allowed to do. A value outside the closed sets is not applied and the
//! default is drawn.

use serde::{Deserialize, Serialize};

/// How much room rows and tables take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Density {
    #[default]
    Roomy,
    Compact,
}

impl Density {
    /// The values the stored preference may hold, in the order they are offered.
    pub const ALL: [Density; 2] = [Density::Roomy, Density::Compact];

    /// The stored word.
    pub fn id(self) -> &'static str {
        match self {
            Density::Roomy => "roomy",
            Density::Compact => "compact",
        }
    }

    /// The word shown to the person.
    pub fn label(self) -> &'static str {
        match self {
            Density::Roomy => "Roomy",
            Density::Compact => "Compact",
        }
    }

    /// The stored word as a density; `None` for anything outside the set.
    pub fn from_id(id: &str) -> Option<Density> {
        Density::ALL.into_iter().find(|density| density.id() == id)
    }

    /// The factor on row heights and row padding.
    pub fn row_factor(self) -> f32 {
        match self {
            Density::Roomy => 1.0,
            Density::Compact => 0.85,
        }
    }
}

/// The size of all type in the interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextSize {
    Small,
    #[default]
    Default,
    Large,
}

impl TextSize {
    /// The values the stored preference may hold, in the order they are offered.
    pub const ALL: [TextSize; 3] = [TextSize::Small, TextSize::Default, TextSize::Large];

    /// The stored word.
    pub fn id(self) -> &'static str {
        match self {
            TextSize::Small => "small",
            TextSize::Default => "default",
            TextSize::Large => "large",
        }
    }

    /// The word shown to the person.
    pub fn label(self) -> &'static str {
        match self {
            TextSize::Small => "Small",
            TextSize::Default => "Default",
            TextSize::Large => "Large",
        }
    }

    /// The stored word as a text size; `None` for anything outside the set.
    pub fn from_id(id: &str) -> Option<TextSize> {
        TextSize::ALL.into_iter().find(|size| size.id() == id)
    }

    /// The factor on every type size.
    pub fn type_factor(self) -> f32 {
        match self {
            TextSize::Small => 0.90,
            TextSize::Default => 1.0,
            TextSize::Large => 1.15,
        }
    }
}

/// The smallest row height, in pixels, a compact density may draw: a row stays
/// a usable target.
pub const MIN_ROW_PX: f32 = 24.0;

/// `value` scaled by `factor` and rounded once to whole pixels.
pub fn scaled_px(value: f32, factor: f32) -> f32 {
    // The default settings change nothing: a size a layout table states in
    // fractions of a pixel is drawn exactly, never rounded.
    if factor == 1.0 {
        value
    } else {
        (value * factor).round()
    }
}

/// A row height under `density`: scaled, rounded once, never under
/// [`MIN_ROW_PX`] (or the roomy height itself when that is already smaller).
pub fn row_px(value: f32, density: Density) -> f32 {
    scaled_px(value, density.row_factor()).max(MIN_ROW_PX.min(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_closed_sets_round_trip_their_stored_words() {
        for density in Density::ALL {
            assert_eq!(Density::from_id(density.id()), Some(density));
        }
        for size in TextSize::ALL {
            assert_eq!(TextSize::from_id(size.id()), Some(size));
        }
        assert_eq!(Density::from_id("cosy"), None);
        assert_eq!(Density::from_id("Roomy"), None);
        assert_eq!(TextSize::from_id("huge"), None);
        assert_eq!(TextSize::from_id(""), None);
    }

    #[test]
    fn the_defaults_are_roomy_and_default_and_scale_by_one() {
        assert_eq!(Density::default(), Density::Roomy);
        assert_eq!(TextSize::default(), TextSize::Default);
        assert_eq!(row_px(28.0, Density::Roomy), 28.0);
        assert_eq!(scaled_px(13.0, TextSize::Default.type_factor()), 13.0);
        // A fractional size is left exactly as the table states it.
        assert_eq!(scaled_px(10.5, TextSize::Default.type_factor()), 10.5);
        assert_eq!(row_px(26.4, Density::Roomy), 26.4);
    }

    #[test]
    fn compact_rows_round_once_and_keep_the_minimum_target() {
        assert_eq!(row_px(28.0, Density::Compact), 24.0);
        assert_eq!(row_px(26.0, Density::Compact), 24.0);
        assert_eq!(row_px(46.0, Density::Compact), 39.0);
        // A row already under the minimum is not grown by compact.
        assert_eq!(row_px(20.0, Density::Compact), 20.0);
    }

    #[test]
    fn type_sizes_scale_by_the_stated_factors_in_whole_pixels() {
        assert_eq!(scaled_px(13.0, TextSize::Small.type_factor()), 12.0);
        assert_eq!(scaled_px(13.0, TextSize::Large.type_factor()), 15.0);
        assert_eq!(scaled_px(10.0, TextSize::Small.type_factor()), 9.0);
    }
}
