//! Lab: the look a theme carries beyond its six colours, and a whole theme
//! written as one file.
//!
//! A signed theme item holds a palette and picture bindings. Everything else
//! a renderer draws with (the opacity steps on ink, how a sheet and a rule
//! are drawn, how a picture is treated, the typefaces) is a constant in the
//! renderer. This module is the data form of those values, so a renderer can
//! take them from a theme. It is not wired into the signed theme kind or the
//! catalogue a daemon serves: a fixture reads a theme file directly.
//!
//! The file is values first and prose after: a YAML block between two `---`
//! lines, then the theme's own account of itself in Markdown.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::art::PictureBinding;
use crate::theme_preference::{ThemeBody, ThemePalette};

/// A whole theme as one file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeFile {
    pub id: String,
    pub title: String,
    pub palette: ThemePalette,
    /// Pictures for a subject with none of its own, by slot word, as a signed
    /// theme item binds them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grounds: BTreeMap<String, Vec<PictureBinding>>,
    /// The picture drawn behind a named Surface, by Surface ref, as a signed
    /// theme item binds them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub surface_grounds: BTreeMap<String, PictureBinding>,
    pub look: ThemeLook,
    /// The prose under the values: what the look is about, how to use it,
    /// what to avoid, and its credits. Never parsed.
    #[serde(skip)]
    pub account: String,
}

impl ThemeFile {
    /// Read a theme file: the values between the first two `---` lines, and
    /// the prose after them.
    pub fn parse(text: &str) -> Result<ThemeFile, String> {
        let rest = text
            .strip_prefix("---\n")
            .ok_or("a theme file starts with a line of three dashes")?;
        let (values, account) = rest
            .split_once("\n---\n")
            .or_else(|| rest.strip_suffix("\n---").map(|values| (values, "")))
            .ok_or("a theme file's values end with a line of three dashes")?;
        let mut theme: ThemeFile =
            serde_yaml::from_str(values).map_err(|error| format!("theme values: {error}"))?;
        theme.account = account.trim().to_string();
        theme.validate()?;
        Ok(theme)
    }

    /// The part of the file a signed theme item holds today.
    pub fn body(&self) -> ThemeBody {
        ThemeBody {
            id: self.id.clone(),
            title: self.title.clone(),
            palette: self.palette.clone(),
            grounds: self.grounds.clone(),
            surface_grounds: self.surface_grounds.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.body().validate(&self.id)?;
        self.look.validate()
    }
}

/// Every look value a renderer takes from a theme. Each is required: a theme
/// is complete in itself, and a renderer holds no value to fall back on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeLook {
    pub ink: InkSteps,
    pub solid: SolidSteps,
    pub surfaces: Surfaces,
    pub pictures: PictureTreatment,
    pub lettering: Lettering,
}

/// How strong `ink` is drawn for each kind of text, as an opacity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InkSteps {
    /// Titles, the selected row's name, values.
    pub strong: f32,
    /// Prose, table values.
    pub body: f32,
    /// One-line headlines, the kind column.
    pub soft: f32,
    /// Field names, detail text, state words.
    pub dim: f32,
    /// Coverage sentences, placeholders.
    pub faint: f32,
    /// Chevrons, separators.
    pub mute: f32,
}

/// The ground colour mixed toward ink, for what cannot be see-through: each
/// is how far toward ink.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolidSteps {
    /// A control's fill, at rest, raised, and selected or under the pointer.
    pub plane: f32,
    pub plane_raised: f32,
    pub plane_selected: f32,
    /// The edge of a secondary button on a page.
    pub line_strong: f32,
    /// Secondary text on a page: a heading's line, labels.
    pub muted: f32,
    /// Text for what is absent or unavailable.
    pub faint: f32,
    /// The overlay sheet's fill.
    pub sheet: f32,
}

/// How sheets, edges and rules are drawn, each an opacity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Surfaces {
    /// A sheet's fill: the ground colour over the picture.
    pub sheet_fill: f32,
    /// A sheet's edge: ink.
    pub sheet_border: f32,
    /// The edge of the sheet that holds focus.
    pub sheet_focus: f32,
    /// The selected row's fill: ink.
    pub select_fill: f32,
    /// A rule between things: ink.
    pub rule: f32,
    /// The edge of a chip or an input: ink.
    pub control_border: f32,
    /// The edge of a secondary button: ink.
    pub control_border_strong: f32,
    /// The switcher and the status islands: the ground colour, and their
    /// edge in ink.
    pub bar_fill: f32,
    pub bar_border: f32,
    /// The ground colour drawn over everything behind an overlay.
    pub scrim_fill: f32,
}

/// How a picture is treated in each place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PictureTreatment {
    pub behind_tiles: BehindTiles,
    pub behind_page: BehindPage,
}

/// Behind tiles the picture is soft and washed with the ground colour.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehindTiles {
    pub opacity: f32,
    /// Blur, in points; 0 leaves the picture sharp.
    pub blur: f32,
    /// The wash of ground colour at the top and at the bottom.
    pub wash_top: f32,
    pub wash_bottom: f32,
}

/// Behind a page the picture is sharp and large, shaded on the left for the
/// heading and darkened toward the corners.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehindPage {
    pub opacity: f32,
    pub shade: PageShade,
    pub vignette: PageVignette,
}

/// The ground colour laid over the left of a page's picture, behind the
/// heading. `left` and `third` at 0 turn it off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageShade {
    /// How strong at the left edge, and at a third of the width.
    pub left: f32,
    pub third: f32,
    /// How far across it ends, as a part of the width.
    pub clear_at: f32,
}

/// The ground colour laid around the edges of a page's picture. A
/// `strength` of 0 turns it off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageVignette {
    /// How strong at its outer edge.
    pub strength: f32,
    /// Its centre, as parts of the width and the height.
    pub center: [f32; 2],
    /// How far it reaches from the centre, as parts of the width and the
    /// height.
    pub radius: [f32; 2],
    /// How far out the picture stays clear, as a part of the reach.
    pub clear_until: f32,
}

/// The theme's typefaces, by what they set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lettering {
    /// Working text.
    pub reading: Face,
    /// Ids, paths and code.
    pub code: Face,
    /// The name of a thing at display size.
    pub names: NameFace,
    /// Font files the theme brings, as paths beside the theme file. The
    /// shell's own faces need none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Face {
    pub family: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameFace {
    pub family: String,
    pub weight: f32,
    /// The face's size against the shell's display size: faces with a low
    /// x-height read small at the same size.
    pub scale: f32,
    /// Letter spacing, in points at the display size.
    pub tracking: f32,
}

impl ThemeLook {
    pub fn validate(&self) -> Result<(), String> {
        let opacities = [
            ("ink.strong", self.ink.strong),
            ("ink.body", self.ink.body),
            ("ink.soft", self.ink.soft),
            ("ink.dim", self.ink.dim),
            ("ink.faint", self.ink.faint),
            ("ink.mute", self.ink.mute),
            ("solid.plane", self.solid.plane),
            ("solid.plane_raised", self.solid.plane_raised),
            ("solid.plane_selected", self.solid.plane_selected),
            ("solid.line_strong", self.solid.line_strong),
            ("solid.muted", self.solid.muted),
            ("solid.faint", self.solid.faint),
            ("solid.sheet", self.solid.sheet),
            ("surfaces.bar_fill", self.surfaces.bar_fill),
            ("surfaces.bar_border", self.surfaces.bar_border),
            ("surfaces.scrim_fill", self.surfaces.scrim_fill),
            ("surfaces.sheet_fill", self.surfaces.sheet_fill),
            ("surfaces.sheet_border", self.surfaces.sheet_border),
            ("surfaces.sheet_focus", self.surfaces.sheet_focus),
            ("surfaces.select_fill", self.surfaces.select_fill),
            ("surfaces.rule", self.surfaces.rule),
            ("surfaces.control_border", self.surfaces.control_border),
            (
                "surfaces.control_border_strong",
                self.surfaces.control_border_strong,
            ),
            (
                "pictures.behind_tiles.opacity",
                self.pictures.behind_tiles.opacity,
            ),
            (
                "pictures.behind_tiles.wash_top",
                self.pictures.behind_tiles.wash_top,
            ),
            (
                "pictures.behind_tiles.wash_bottom",
                self.pictures.behind_tiles.wash_bottom,
            ),
            (
                "pictures.behind_page.opacity",
                self.pictures.behind_page.opacity,
            ),
            (
                "pictures.behind_page.shade.left",
                self.pictures.behind_page.shade.left,
            ),
            (
                "pictures.behind_page.shade.third",
                self.pictures.behind_page.shade.third,
            ),
            (
                "pictures.behind_page.vignette.strength",
                self.pictures.behind_page.vignette.strength,
            ),
            (
                "pictures.behind_page.vignette.center x",
                self.pictures.behind_page.vignette.center[0],
            ),
            (
                "pictures.behind_page.vignette.center y",
                self.pictures.behind_page.vignette.center[1],
            ),
        ];
        for (name, value) in opacities {
            if !(0.0..=1.0).contains(&value) {
                return Err(format!("{name} is {value}; an opacity is 0 to 1"));
            }
        }
        let blur = self.pictures.behind_tiles.blur;
        if !(0.0..=64.0).contains(&blur) {
            return Err(format!("pictures.behind_tiles.blur is {blur}; 0 to 64"));
        }
        // The shade passes a third of the width before it clears.
        let clear = self.pictures.behind_page.shade.clear_at;
        if !(clear > 0.33 && clear <= 1.0) {
            return Err(format!(
                "pictures.behind_page.shade.clear_at is {clear}; above 0.33, at most 1"
            ));
        }
        let vignette = &self.pictures.behind_page.vignette;
        for reach in vignette.radius {
            if !(reach > 0.0 && reach <= 4.0) {
                return Err(format!(
                    "pictures.behind_page.vignette.radius has {reach}; above 0, at most 4"
                ));
            }
        }
        if !(0.0..1.0).contains(&vignette.clear_until) {
            return Err(format!(
                "pictures.behind_page.vignette.clear_until is {}; 0 to under 1",
                vignette.clear_until
            ));
        }
        for (name, family) in [
            ("lettering.reading", &self.lettering.reading.family),
            ("lettering.code", &self.lettering.code.family),
            ("lettering.names", &self.lettering.names.family),
        ] {
            if family.trim().is_empty() || family.len() > 100 {
                return Err(format!("{name}.family must be 1 to 100 characters"));
            }
        }
        for file in &self.lettering.files {
            let plain = !file.is_empty()
                && !file.starts_with('/')
                && file.split('/').all(|part| !part.is_empty() && part != "..");
            if !plain || !(file.ends_with(".ttf") || file.ends_with(".otf")) {
                return Err(format!(
                    "lettering.files: `{file}` must be a .ttf or .otf path beside the theme file"
                ));
            }
        }
        let names = &self.lettering.names;
        if !(100.0..=900.0).contains(&names.weight) {
            return Err(format!(
                "lettering.names.weight is {}; 100 to 900",
                names.weight
            ));
        }
        if !(0.5..=2.0).contains(&names.scale) {
            return Err(format!(
                "lettering.names.scale is {}; 0.5 to 2",
                names.scale
            ));
        }
        if !(-8.0..=8.0).contains(&names.tracking) {
            return Err(format!(
                "lettering.names.tracking is {}; -8 to 8",
                names.tracking
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ThemeFile;

    const STOIC: &str = include_str!("../../rune/fixtures/lab-themes/stoic.md");

    #[test]
    fn the_stoic_file_parses_with_its_account() {
        let theme = ThemeFile::parse(STOIC).expect("the stoic theme file is valid");
        assert_eq!(theme.id, "stoic");
        assert!(!theme.account.is_empty());
        assert_eq!(
            theme
                .surface_grounds
                .get("surface:ryeos/ui/base-observe")
                .map(|binding| binding.picture.as_str()),
            Some("picture:ryeos/marble-youth")
        );
    }

    #[test]
    fn a_value_out_of_range_is_refused_by_name() {
        let text = STOIC.replace("strong: 0.96", "strong: 1.4");
        let error = ThemeFile::parse(&text).expect_err("an opacity above 1 is refused");
        assert!(error.contains("ink.strong"), "{error}");
    }

    #[test]
    fn a_missing_value_is_refused() {
        let text = STOIC.replace("    rule: 0.10\n", "");
        assert!(ThemeFile::parse(&text).is_err());
    }

    #[test]
    fn a_font_file_outside_the_theme_is_refused() {
        let text = STOIC.replace(
            "      tracking: -1.5\n",
            "      tracking: -1.5\n    files: [\"../other.ttf\"]\n",
        );
        assert_ne!(text, STOIC);
        let error = ThemeFile::parse(&text).expect_err("a path that leaves the theme is refused");
        assert!(error.contains("lettering.files"), "{error}");
    }
}
