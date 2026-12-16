//! The RyeOS look: the colour, opacity, surface, radius, gap and type tokens,
//! the colours of the theme in force (served by the daemon as signed theme
//! items; the embedded boot theme draws until they arrive), and the shell
//! palette derived from them.

use std::sync::{OnceLock, RwLock};

use rune::Color;
use rune::tok::{Family, TextStyle};

use ryeos_client_base::layout_table::{LAYOUT, TypeStep};
use ryeos_client_base::theme_look::{ThemeFile, ThemeLook};
use ryeos_client_base::theme_preference::{ThemeCatalogue, ThemeEntry, ThemePalette};
use ryeos_client_base::ui::view_model::RyeosTone;

fn hex(value: &str) -> Color {
    rune::color::hex(value).expect("palette entries are valid hex")
}

/// The theme in force: its ref (`None` before a catalogue theme is selected,
/// when the embedded boot theme draws) and its tokens. A theme changes colour
/// only; it never moves or resizes anything.
struct Current {
    theme_ref: Option<String>,
    tokens: Tokens,
}

fn current() -> &'static RwLock<Current> {
    static CURRENT: OnceLock<RwLock<Current>> = OnceLock::new();
    CURRENT.get_or_init(|| {
        let boot = embedded(ryeos_client_base::theme_preference::BOOT_THEME)
            .expect("the boot theme is embedded");
        RwLock::new(Current {
            theme_ref: None,
            tokens: boot,
        })
    })
}

/// The tokens of an embedded shipped theme (`night`), for the boot palette
/// and for fixtures. A daemon-served theme is applied with [`use_theme`].
pub fn embedded(id: &str) -> Option<Tokens> {
    ryeos_client_base::theme_preference::embedded_theme(id)
        .map(|body| Tokens::from_palette(&body.palette))
}

/// The theme a stored preference selects from the catalogue the daemon sent,
/// given the platform's light/dark preference: `system` follows the
/// catalogue's pair, a theme ref selects itself, anything else nothing.
pub fn for_preference<'a>(
    catalogue: &'a ThemeCatalogue,
    stored: &str,
    system_dark: bool,
) -> Option<&'a ThemeEntry> {
    catalogue.resolve(stored, system_dark)
}

/// Select the theme every later draw uses.
pub fn use_theme(theme: &ThemeEntry) {
    let tokens = Tokens::from_palette(&theme.palette);
    let mut current = current()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    current.theme_ref = Some(theme.theme_ref.clone());
    current.tokens = tokens;
}

/// Select the embedded theme `id` for every later draw; false, with nothing
/// changed, for an id that is not embedded.
pub fn use_embedded(id: &str) -> bool {
    let Some(tokens) = embedded(id) else {
        return false;
    };
    let mut current = current()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    current.theme_ref = Some(format!("theme:ryeos/{id}"));
    current.tokens = tokens;
    true
}

/// Lab: select a theme file for every later draw: its colours and its look.
/// Its ref is `theme:lab/<id>`.
pub fn use_theme_file(theme: &ThemeFile) {
    let tokens = Tokens {
        look: Look::of(&theme.look),
        ..Tokens::from_palette(&theme.palette)
    };
    let mut current = current()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    current.theme_ref = Some(format!("theme:lab/{}", theme.id));
    current.tokens = tokens;
}

/// The ref of the theme in force; `None` while the boot theme draws.
pub fn current_theme_ref() -> Option<String> {
    current()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .theme_ref
        .clone()
}

// ---- Tokens ----

/// The six colours of a theme. Everything else is `ink` at an opacity step or
/// `bg` at an opacity.
#[derive(Clone, Copy)]
pub struct Tokens {
    /// Ground under the picture; base of sheets.
    pub bg: Color,
    /// All text and marks, at an opacity step.
    pub ink: Color,
    /// Tone `accent`: running, live, the focused tile's border.
    pub accent: Color,
    /// Tone `good`.
    pub good: Color,
    /// Tone `warn`: needs you, unavailable, cancelled.
    pub warn: Color,
    /// Tone `danger`.
    pub danger: Color,
    /// Lab: every other look value the theme gives.
    pub look: Look,
}

/// Lab: the look values of the theme in force beyond its six colours. A
/// theme file gives every one ([`Look::of`]); a signed theme item holds a
/// palette only today, and draws with [`Look::SHIPPED`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    pub ink_strong: f32,
    pub ink_body: f32,
    pub ink_soft: f32,
    pub ink_dim: f32,
    pub ink_faint: f32,
    pub ink_mute: f32,
    pub sheet_fill: f32,
    pub sheet_border: f32,
    pub sheet_focus: f32,
    pub select_fill: f32,
    pub rule: f32,
    pub control_border: f32,
    pub control_border_strong: f32,
    pub bar_fill: f32,
    pub bar_border: f32,
    pub scrim_fill: f32,
    pub plane: f32,
    pub plane_raised: f32,
    pub plane_selected: f32,
    pub line_strong: f32,
    pub muted: f32,
    pub faint: f32,
    pub sheet_mix: f32,
    pub ground_opacity: f32,
    pub ground_blur: f32,
    pub ground_wash_top: f32,
    pub ground_wash_bottom: f32,
    pub hero_opacity: f32,
    pub hero_shade_left: f32,
    pub hero_shade_third: f32,
    pub hero_shade_clear: f32,
    pub hero_vignette: f32,
    pub hero_vignette_center: [f32; 2],
    pub hero_vignette_radius: [f32; 2],
    pub hero_vignette_clear: f32,
    /// The families behind the working and code faces.
    pub reading: &'static str,
    pub code: &'static str,
    /// The face a name is set in at display size; `None` sets it in the
    /// working face.
    pub name_face: Option<&'static str>,
    pub name_weight: f32,
    pub name_scale: f32,
    pub name_tracking: f32,
}

/// The families Rune embeds, which the shipped look names.
pub const READING_FAMILY: &str = "Inter";
pub const CODE_FAMILY: &str = "IBM Plex Mono";

impl Look {
    /// The look every signed theme item draws with: the constants below.
    pub const SHIPPED: Look = Look {
        ink_strong: INK_STRONG,
        ink_body: INK_BODY,
        ink_soft: INK_SOFT,
        ink_dim: INK_DIM,
        ink_faint: INK_FAINT,
        ink_mute: INK_MUTE,
        sheet_fill: SHEET_FILL,
        sheet_border: SHEET_BORDER,
        sheet_focus: SHEET_FOCUS,
        select_fill: SELECT_FILL,
        rule: RULE,
        control_border: CONTROL_BORDER,
        control_border_strong: CONTROL_BORDER_STRONG,
        bar_fill: BAR_FILL,
        bar_border: BAR_BORDER,
        scrim_fill: SCRIM_FILL,
        plane: PLANE,
        plane_raised: PLANE_RAISED,
        plane_selected: PLANE_SELECTED,
        line_strong: LINE_STRONG,
        muted: MUTED,
        faint: FAINT,
        sheet_mix: SHEET_MIX,
        ground_opacity: GROUND_OPACITY,
        ground_blur: GROUND_BLUR,
        ground_wash_top: GROUND_WASH_TOP,
        ground_wash_bottom: GROUND_WASH_BOTTOM,
        hero_opacity: HERO_OPACITY,
        hero_shade_left: HERO_SHADE_LEFT,
        hero_shade_third: HERO_SHADE_THIRD,
        hero_shade_clear: HERO_SHADE_CLEAR,
        hero_vignette: HERO_VIGNETTE,
        hero_vignette_center: HERO_VIGNETTE_CENTER,
        hero_vignette_radius: HERO_VIGNETTE_RADIUS,
        hero_vignette_clear: HERO_VIGNETTE_CLEAR,
        reading: READING_FAMILY,
        code: CODE_FAMILY,
        name_face: None,
        name_weight: LAYOUT.px.type_scale.regular_weight,
        name_scale: 1.0,
        name_tracking: LAYOUT.px.type_scale.tracking_display,
    };

    /// The look a theme file gives. Family names are kept for the life of
    /// the client: Rune's styles hold them by reference.
    pub fn of(look: &ThemeLook) -> Look {
        let names = &look.lettering.names;
        let reading = family(&look.lettering.reading.family);
        let name_face = family(&names.family);
        Look {
            ink_strong: look.ink.strong,
            ink_body: look.ink.body,
            ink_soft: look.ink.soft,
            ink_dim: look.ink.dim,
            ink_faint: look.ink.faint,
            ink_mute: look.ink.mute,
            sheet_fill: look.surfaces.sheet_fill,
            sheet_border: look.surfaces.sheet_border,
            sheet_focus: look.surfaces.sheet_focus,
            select_fill: look.surfaces.select_fill,
            rule: look.surfaces.rule,
            control_border: look.surfaces.control_border,
            control_border_strong: look.surfaces.control_border_strong,
            bar_fill: look.surfaces.bar_fill,
            bar_border: look.surfaces.bar_border,
            scrim_fill: look.surfaces.scrim_fill,
            plane: look.solid.plane,
            plane_raised: look.solid.plane_raised,
            plane_selected: look.solid.plane_selected,
            line_strong: look.solid.line_strong,
            muted: look.solid.muted,
            faint: look.solid.faint,
            sheet_mix: look.solid.sheet,
            ground_opacity: look.pictures.behind_tiles.opacity,
            ground_blur: look.pictures.behind_tiles.blur,
            ground_wash_top: look.pictures.behind_tiles.wash_top,
            ground_wash_bottom: look.pictures.behind_tiles.wash_bottom,
            hero_opacity: look.pictures.behind_page.opacity,
            hero_shade_left: look.pictures.behind_page.shade.left,
            hero_shade_third: look.pictures.behind_page.shade.third,
            hero_shade_clear: look.pictures.behind_page.shade.clear_at,
            hero_vignette: look.pictures.behind_page.vignette.strength,
            hero_vignette_center: look.pictures.behind_page.vignette.center,
            hero_vignette_radius: look.pictures.behind_page.vignette.radius,
            hero_vignette_clear: look.pictures.behind_page.vignette.clear_until,
            reading,
            code: family(&look.lettering.code.family),
            // A name in the working face is set through the working slot,
            // so it follows the slot's own fallbacks.
            name_face: (name_face != reading).then_some(name_face),
            name_weight: names.weight,
            name_scale: names.scale,
            name_tracking: names.tracking,
        }
    }
}

/// A family name held for the life of the client, one copy per name.
fn family(name: &str) -> &'static str {
    static NAMES: OnceLock<RwLock<Vec<&'static str>>> = OnceLock::new();
    let names = NAMES.get_or_init(|| RwLock::new(vec![READING_FAMILY, CODE_FAMILY]));
    let mut names = names
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(held) = names.iter().find(|held| **held == name) {
        return held;
    }
    let held: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(held);
    held
}

/// Opacity steps on `ink`: titles, the selected row's name, values.
pub const INK_STRONG: f32 = 0.96;
/// Prose, table values.
pub const INK_BODY: f32 = 0.90;
/// One-line entry headlines, the kind column.
pub const INK_SOFT: f32 = 0.72;
/// Field names, detail text, state words.
pub const INK_DIM: f32 = 0.45;
/// Coverage and "does not prove" sentences, placeholders.
pub const INK_FAINT: f32 = 0.38;
/// Chevrons, separators.
pub const INK_MUTE: f32 = 0.30;

/// `picture`: the ground behind the tiles is drawn this strong (opacity) and
/// this soft (blur sigma, points), under a vertical wash of `bg` that runs
/// from [`GROUND_WASH_TOP`] at the top to [`GROUND_WASH_BOTTOM`] at the bottom.
pub const GROUND_OPACITY: f32 = 0.70;
pub const GROUND_BLUR: f32 = 10.0;
pub const GROUND_WASH_TOP: f32 = 0.45;
pub const GROUND_WASH_BOTTOM: f32 = 0.90;

/// The hero ground a page view set draws: the picture sharp and large at
/// [`HERO_OPACITY`], the left third shaded with `bg` for the type (from
/// [`HERO_SHADE_LEFT`] at the edge, through [`HERO_SHADE_THIRD`] at a third of
/// the width, clear by [`HERO_SHADE_CLEAR`]), and a vignette of `bg` that
/// reaches [`HERO_VIGNETTE`] at the corners.
pub const HERO_OPACITY: f32 = 0.92;
pub const HERO_SHADE_LEFT: f32 = 0.94;
pub const HERO_SHADE_THIRD: f32 = 0.70;
pub const HERO_SHADE_CLEAR: f32 = 0.62;
pub const HERO_VIGNETTE: f32 = 0.88;
/// The vignette's centre and reach as parts of the width and the height, and
/// how far out the picture stays clear, as a part of the reach.
pub const HERO_VIGNETTE_CENTER: [f32; 2] = [0.62, 0.45];
pub const HERO_VIGNETTE_RADIUS: [f32; 2] = [0.62, 0.75];
pub const HERO_VIGNETTE_CLEAR: f32 = 0.55;

/// `sheet.fill`: `bg` at this opacity over the picture.
pub const SHEET_FILL: f32 = 0.58;
/// `sheet.border`: `ink` at this opacity, 1 px.
pub const SHEET_BORDER: f32 = 0.08;
/// `sheet.focus`: `accent` at this opacity, 1 px.
pub const SHEET_FOCUS: f32 = 0.70;
/// `select.fill`: `ink` at this opacity.
pub const SELECT_FILL: f32 = 0.08;
/// `rule`: `ink` at this opacity, 1 px.
pub const RULE: f32 = 0.10;
/// `control.border`: `ink` at this opacity, 1 px, for chips and the composer.
pub const CONTROL_BORDER: f32 = 0.12;
/// `control.border` at its strong end, for secondary buttons.
pub const CONTROL_BORDER_STRONG: f32 = 0.18;

pub const RADIUS_TILE: f32 = LAYOUT.px.spacing.radius_tile;
pub const RADIUS_CARD: f32 = LAYOUT.px.spacing.radius_card;
pub const RADIUS_BUBBLE: f32 = LAYOUT.px.spacing.radius_bubble;
pub const RADIUS_ROW: f32 = LAYOUT.px.spacing.radius_row;
pub const RADIUS_BUTTON: f32 = LAYOUT.px.spacing.radius_button;

/// `radius.pill`: half the height.
pub const fn radius_pill(height: f32) -> f32 {
    height / 2.0
}

/// `gap.tile`: between tiles.
pub const GAP_TILE: f32 = LAYOUT.px.spacing.gap_tile;
/// `pad.tile`: inside a tile, horizontal.
pub const PAD_TILE: f32 = LAYOUT.px.spacing.pad_tile;

impl Tokens {
    /// The tokens a theme's palette names.
    pub fn from_palette(palette: &ThemePalette) -> Tokens {
        Tokens {
            bg: hex(&palette.bg),
            ink: hex(&palette.ink),
            accent: hex(&palette.accent),
            good: hex(&palette.good),
            warn: hex(&palette.warn),
            danger: hex(&palette.danger),
            look: Look::SHIPPED,
        }
    }

    /// The tokens of the theme in force.
    pub fn get() -> Tokens {
        current()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tokens
    }

    /// `ink` at an opacity.
    pub fn ink_at(&self, opacity: f32) -> Color {
        self.ink.alpha(opacity)
    }

    /// `bg` at an opacity.
    pub fn bg_at(&self, opacity: f32) -> Color {
        self.bg.alpha(opacity)
    }

    pub fn ink_strong(&self) -> Color {
        self.ink_at(self.look.ink_strong)
    }
    pub fn ink_body(&self) -> Color {
        self.ink_at(self.look.ink_body)
    }
    pub fn ink_soft(&self) -> Color {
        self.ink_at(self.look.ink_soft)
    }
    pub fn ink_dim(&self) -> Color {
        self.ink_at(self.look.ink_dim)
    }
    pub fn ink_faint(&self) -> Color {
        self.ink_at(self.look.ink_faint)
    }
    pub fn ink_mute(&self) -> Color {
        self.ink_at(self.look.ink_mute)
    }

    pub fn sheet_fill(&self) -> Color {
        self.bg_at(self.look.sheet_fill)
    }
    pub fn sheet_border(&self) -> Color {
        self.ink_at(self.look.sheet_border)
    }
    pub fn sheet_focus(&self) -> Color {
        if lab_accent_asks() {
            self.focus()
        } else {
            self.accent.alpha(self.look.sheet_focus)
        }
    }
    pub fn select_fill(&self) -> Color {
        self.ink_at(self.look.select_fill)
    }
    pub fn rule(&self) -> Color {
        self.ink_at(self.look.rule)
    }
    pub fn control_border(&self) -> Color {
        self.ink_at(self.look.control_border)
    }
    pub fn control_border_strong(&self) -> Color {
        self.ink_at(self.look.control_border_strong)
    }

    /// The colour of a tone; no tone has none, and there is no fifth colour.
    pub fn tone(&self, tone: RyeosTone) -> Option<Color> {
        match tone {
            RyeosTone::Accent => Some(self.live()),
            RyeosTone::Good => Some(self.good),
            RyeosTone::Warn => Some(self.warn),
            RyeosTone::Danger => Some(self.danger),
            RyeosTone::Neutral => None,
        }
    }
}

// ---- Lab: the typeface for names ----

/// Lab: the style a name is set in at display size. `RYEOS_LAB_NAME_FACE`
/// names a family (registered, or installed on a native host) and
/// `RYEOS_LAB_NAME_WEIGHT` its weight; without them a name is set as the
/// theme's look says, which for a signed theme item is the UI face at the
/// display tracking, as shipped.
pub fn name(size: f32) -> TextStyle {
    static FACE: OnceLock<Option<(&'static str, f32)>> = OnceLock::new();
    let face = FACE.get_or_init(|| {
        let family = std::env::var("RYEOS_LAB_NAME_FACE")
            .ok()
            .filter(|v| !v.is_empty())?;
        let weight = std::env::var("RYEOS_LAB_NAME_WEIGHT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(LAYOUT.px.type_scale.regular_weight);
        Some((&*Box::leak(family.into_boxed_str()), weight))
    });
    if let Some((family, weight)) = face {
        return TextStyle::new(size, *weight).family(Family::Named(family));
    }
    let look = Tokens::get().look;
    let style = TextStyle::new(size * look.name_scale, look.name_weight);
    let style = match look.name_face {
        Some(face) => style.family(Family::Named(face)),
        None => style.family(UI),
    };
    if look.name_tracking == 0.0 {
        style
    } else {
        style.tracking(look.name_tracking)
    }
}

// ---- Lab: one meaning for the accent ----

/// Lab: `RYEOS_LAB_ACCENT=asks` gives the accent one meaning, "needs you".
/// A running thing then takes plain ink and focus takes an ink ring. Without
/// it the colours are as shipped: accent for running, focus and an open
/// menu; warn for needs you.
pub fn lab_accent_asks() -> bool {
    static ASKS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ASKS.get_or_init(|| std::env::var("RYEOS_LAB_ACCENT").is_ok_and(|v| v == "asks"))
}
/// Lab: `ink` at this opacity is the focus ring under `RYEOS_LAB_ACCENT=asks`.
pub const LAB_FOCUS_RING: f32 = 0.55;

impl Tokens {
    /// A thing that needs the person: an approval, a question, a count of them.
    pub fn ask(&self) -> Color {
        if lab_accent_asks() {
            self.accent
        } else {
            self.warn
        }
    }
    /// A thing that is running or live.
    pub fn live(&self) -> Color {
        if lab_accent_asks() {
            self.ink_soft()
        } else {
            self.accent
        }
    }
    /// The edge or mark of what holds focus or is open.
    pub fn focus(&self) -> Color {
        if lab_accent_asks() {
            self.ink_at(LAB_FOCUS_RING)
        } else {
            self.accent
        }
    }
}

// ---- Lab: the heading's numbers as one line ----

/// Lab: whether a heading draws its numbers as one line led by the toned one
/// (`RYEOS_LAB_HEADING=line`) or as large figures (the default).
pub fn lab_heading_line() -> bool {
    static LINE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LINE.get_or_init(|| std::env::var("RYEOS_LAB_HEADING").is_ok_and(|v| v == "line"))
}
/// Lab: whether a page's tiles other than its heading keep their sheet
/// (`RYEOS_LAB_PAGE_TILES=sheet`), so their text is not laid straight on the
/// picture; the default leaves every tile of a page bare.
pub fn lab_page_sheets() -> bool {
    static SHEETS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SHEETS.get_or_init(|| std::env::var("RYEOS_LAB_PAGE_TILES").is_ok_and(|v| v == "sheet"))
}
/// Lab: the gap between the parts of that line, the dot's size, and the gap
/// between the dot and its words.
pub const LAB_STATUS_GAP: f32 = 22.0;
pub const LAB_STATUS_DOT: f32 = 8.0;
pub const LAB_STATUS_DOT_GAP: f32 = 10.0;

// ---- Type ----

/// The launcher's find line.
pub const TYPE_FIND: TextStyle = style(LAYOUT.px.type_scale.find);
/// Prose, message, composer placeholder.
pub const TYPE_PROSE: TextStyle = style(LAYOUT.px.type_scale.prose);
/// Tile title, dock title.
pub const TYPE_TITLE: TextStyle = style(LAYOUT.px.type_scale.title);
/// One-line entry headline and detail.
pub const TYPE_LINE: TextStyle = style(LAYOUT.px.type_scale.line);
/// Section values.
pub const TYPE_CELL: TextStyle = style(LAYOUT.px.type_scale.cell);
/// Table cells, state words, field names.
pub const TYPE_SMALL: TextStyle = style(LAYOUT.px.type_scale.small);
/// Chips, key hints, usage.
pub const TYPE_MICRO: TextStyle = style(LAYOUT.px.type_scale.micro);
/// Coverage sentences.
pub const TYPE_NOTE: TextStyle = style(LAYOUT.px.type_scale.note);
/// A key chip's text (status bar hints).
pub const TYPE_KEY: TextStyle = style(LAYOUT.px.type_scale.key);
/// Column headers and section titles; the caller sets the text in upper case.
pub const TYPE_LABEL: TextStyle = style(LAYOUT.px.type_scale.label);

/// A table type step as a text style.
pub const fn style(step: TypeStep) -> TextStyle {
    let base = TextStyle::new(step.size, step.weight);
    if step.tracking == 0.0 {
        base
    } else {
        base.tracking(step.tracking)
    }
}

/// The same style at the table's medium weight.
pub const fn medium(style: TextStyle) -> TextStyle {
    TextStyle {
        weight: LAYOUT.px.type_scale.medium_weight,
        ..style
    }
}

/// `type.mono`: the monospace face at the size of the sans token it replaces.
pub const fn mono(style: TextStyle) -> TextStyle {
    style.family(Family::Mono)
}

// ---- The shell palette ----

/// Surface and ink colours the shell draws with, derived from the theme's
/// tokens so every theme reaches every surface.
pub struct Palette {
    pub bg: Color,
    pub plane: Color,
    pub plane_raised: Color,
    pub plane_selected: Color,
    pub line: Color,
    pub line_strong: Color,
    pub text: Color,
    pub muted: Color,
    pub faint: Color,
    pub accent: Color,
    pub accent_bright: Color,
    pub yellow: Color,
    pub green: Color,
    pub red: Color,
}

impl Palette {
    pub fn get() -> Palette {
        Palette::of(Tokens::get())
    }

    pub fn of(t: Tokens) -> Palette {
        let over = |opacity: f32| t.bg.mix(t.ink, opacity);
        Palette {
            bg: t.bg,
            plane: over(t.look.plane),
            plane_raised: over(t.look.plane_raised),
            plane_selected: over(t.look.plane_selected),
            line: over(t.look.rule),
            line_strong: over(t.look.line_strong),
            text: t.ink,
            muted: over(t.look.muted),
            faint: over(t.look.faint),
            accent: t.accent,
            accent_bright: t.accent,
            yellow: t.warn,
            green: t.good,
            red: t.danger,
        }
    }

    /// The ink a semantic tone takes; neutral keeps `fallback`.
    pub fn tone(&self, tone: RyeosTone, fallback: Color) -> Color {
        match tone {
            RyeosTone::Good => self.green,
            RyeosTone::Warn => self.yellow,
            RyeosTone::Danger => self.red,
            RyeosTone::Accent if lab_accent_asks() => self.text,
            RyeosTone::Accent => self.accent_bright,
            RyeosTone::Neutral => fallback,
        }
    }

    /// The left rule of a notice in a tone.
    pub fn notice_rule(&self, tone: RyeosTone) -> Color {
        match tone {
            RyeosTone::Good => self.green,
            RyeosTone::Warn => self.yellow,
            RyeosTone::Danger => self.red,
            RyeosTone::Accent | RyeosTone::Neutral => self.accent,
        }
    }
}

/// The interface face (Inter) and the data face (IBM Plex Mono).
pub const UI: Family = Family::Sans;
pub const DATA: Family = Family::Mono;

pub const fn ui(size: f32) -> TextStyle {
    TextStyle::new(size, LAYOUT.px.type_scale.regular_weight).family(UI)
}

pub const fn data(size: f32) -> TextStyle {
    TextStyle::new(size, LAYOUT.px.type_scale.regular_weight).family(DATA)
}

/// Which embedded face a string is set in.
#[derive(Clone, Copy, PartialEq)]
pub enum Face {
    Ui,
}

/// Core-projected text with each symbol its face lacks replaced by one it has.
/// On the web Rune draws only from its embedded faces, so a missing symbol
/// would show as a missing glyph; the core's strings are shared with the
/// terminal and stay as they are.
pub fn drawable(text: &str, face: Face) -> std::borrow::Cow<'_, str> {
    let swap = |ch: char| -> Option<&'static str> {
        match (ch, face) {
            // Neither face has the small triangles.
            ('▸', _) => Some("›"),
            ('▾', Face::Ui) => Some("⌄"),
            // Inter has no partial block.
            ('▍', Face::Ui) => Some("|"),
            _ => None,
        }
    };
    if !text.chars().any(|ch| swap(ch).is_some()) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match swap(ch) {
            Some(with) => out.push_str(with),
            None => out.push(ch),
        }
    }
    std::borrow::Cow::Owned(out)
}

// ---- The shell look (part 5) ----

/// The tabs band's height, and how far the words drop from its top: they sit
/// level with the switcher's chips.
pub const TABS_HEIGHT: f32 = LAYOUT.px.bands.tabs_height;
pub const TABS_TOP: f32 = LAYOUT.px.bands.tabs_top;
/// The Surfaces switcher along the top: its band, 10 above its 30 high island.
pub const SWITCHER_BAND_HEIGHT: f32 = LAYOUT.px.bands.switcher_band_height;
/// The floating status bar's row: its 30 high islands and the 10 beneath.
pub const STATUS_BAR_HEIGHT: f32 = LAYOUT.px.bands.status_bar_height;
/// An island of the status bar.
pub const ISLAND_HEIGHT: f32 = LAYOUT.px.bands.island_height;
/// The Surfaces switcher: its width, its chips and its inset from the edges.
pub const SWITCHER_WIDTH: f32 = LAYOUT.px.bands.switcher_width;
/// The switcher while a Surface is being renamed.
pub const SWITCHER_RENAME_WIDTH: f32 = LAYOUT.px.bands.switcher_rename_width;
pub const SWITCHER_CHIP: f32 = LAYOUT.px.bands.switcher_chip;
pub const SWITCHER_INSET: f32 = LAYOUT.px.bands.switcher_inset;
/// Room the frame leaves at the left of the body (the body adds its own 18).
pub const SWITCHER_ROOM: f32 = LAYOUT.px.bands.switcher_room;
pub const RADIUS_SWITCHER: f32 = LAYOUT.px.bands.radius_switcher;
/// `radius.sheet`: the overlay sheet.
pub const RADIUS_SHEET: f32 = LAYOUT.px.bands.radius_sheet;
/// The switcher and the status islands: `bg` at this opacity.
pub const BAR_FILL: f32 = 0.50;
/// Their border: `ink` at this opacity.
pub const BAR_BORDER: f32 = 0.10;
/// The overlay scrim: `bg` at this opacity.
pub const SCRIM_FILL: f32 = 0.62;
/// The overlay sheet's fill: `bg` mixed this far toward `ink`.
pub const SHEET_MIX: f32 = 0.035;
/// The shell palette's solid steps: `bg` mixed this far toward `ink` for a
/// control's fill (at rest, raised, selected), a strong edge, and muted and
/// faint text.
pub const PLANE: f32 = 0.04;
pub const PLANE_RAISED: f32 = 0.07;
pub const PLANE_SELECTED: f32 = 0.12;
pub const LINE_STRONG: f32 = 0.22;
pub const MUTED: f32 = 0.62;
pub const FAINT: f32 = 0.46;

impl Tokens {
    /// A sheet's solid fill: `bg` mixed toward `ink`.
    pub fn sheet_solid(&self) -> Color {
        self.bg.mix(self.ink, self.look.sheet_mix)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Face, INK_BODY, INK_DIM, INK_FAINT, INK_MUTE, INK_SOFT, INK_STRONG, Palette, Tokens,
        drawable, embedded, hex,
    };
    use ryeos_client_base::theme_preference::{
        SystemThemes, THEME_CATALOGUE_CONTRACT, ThemeCatalogue, ThemeEntry, embedded_theme,
        embedded_theme_ids,
    };
    use ryeos_client_base::ui::view_model::RyeosTone;

    /// The spec's six colours, by theme: bg, ink, accent, good, warn, danger.
    /// The theme items are the single source; this table pins that the items
    /// still carry the spec's values.
    const COLOURS: [(&str, [&str; 6]); 3] = [
        (
            "night",
            [
                "#060708", "#f3f1ec", "#fe8019", "#9ccf8a", "#f2c24f", "#f0604d",
            ],
        ),
        (
            "paper",
            [
                "#ece8df", "#1a1917", "#c2410c", "#3f7a3a", "#a16207", "#b42318",
            ],
        ),
        (
            "gruvbox",
            [
                "#1d2021", "#ebdbb2", "#fe8019", "#b8bb26", "#fabd2f", "#fb4934",
            ],
        ),
    ];

    fn tokens(id: &str) -> Tokens {
        embedded(id).expect("embedded theme")
    }

    #[test]
    fn every_theme_carries_every_colour_token() {
        for (id, [bg, ink, accent, good, warn, danger]) in COLOURS {
            let t = tokens(id);
            assert_eq!(t.bg, hex(bg), "{id} bg");
            assert_eq!(t.ink, hex(ink), "{id} ink");
            assert_eq!(t.accent, hex(accent), "{id} accent");
            assert_eq!(t.good, hex(good), "{id} good");
            assert_eq!(t.warn, hex(warn), "{id} warn");
            assert_eq!(t.danger, hex(danger), "{id} danger");
        }
    }

    #[test]
    fn the_themes_differ_and_each_reaches_the_shell_palette() {
        let ground = |id| Palette::of(tokens(id)).bg;
        assert_ne!(ground("night"), ground("paper"));
        assert_ne!(ground("night"), ground("gruvbox"));
        assert_ne!(ground("paper"), ground("gruvbox"));
        let paper = Palette::of(tokens("paper"));
        assert_eq!(paper.green, tokens("paper").good);
    }

    #[test]
    fn ink_steps_and_surfaces_are_the_specs_opacities() {
        let t = tokens("night");
        assert_eq!(t.ink_strong(), t.ink.alpha(0.96));
        assert_eq!(t.ink_body(), t.ink.alpha(0.90));
        assert_eq!(t.ink_soft(), t.ink.alpha(0.72));
        assert_eq!(t.ink_dim(), t.ink.alpha(0.45));
        assert_eq!(t.ink_faint(), t.ink.alpha(0.38));
        assert_eq!(t.ink_mute(), t.ink.alpha(0.30));
        assert_eq!(
            [INK_STRONG, INK_BODY, INK_SOFT, INK_DIM, INK_FAINT, INK_MUTE],
            [0.96, 0.90, 0.72, 0.45, 0.38, 0.30]
        );
        assert_eq!(t.sheet_fill(), t.bg.alpha(0.58));
        assert_eq!(t.sheet_border(), t.ink.alpha(0.08));
        assert_eq!(t.sheet_focus(), t.accent.alpha(0.70));
        assert_eq!(t.select_fill(), t.ink.alpha(0.08));
        assert_eq!(t.rule(), t.ink.alpha(0.10));
        assert_eq!(t.control_border(), t.ink.alpha(0.12));
        assert_eq!(t.control_border_strong(), t.ink.alpha(0.18));
    }

    #[test]
    fn a_tone_takes_the_specs_colour_and_no_tone_takes_none() {
        for id in embedded_theme_ids() {
            let t = tokens(id);
            assert_eq!(t.tone(RyeosTone::Accent), Some(t.accent));
            assert_eq!(t.tone(RyeosTone::Good), Some(t.good));
            assert_eq!(t.tone(RyeosTone::Warn), Some(t.warn));
            assert_eq!(t.tone(RyeosTone::Danger), Some(t.danger));
            assert_eq!(t.tone(RyeosTone::Neutral), None);
            // The shell palette's tones are the same colours.
            let p = Palette::of(t);
            let fallback = t.ink;
            assert_eq!(p.tone(RyeosTone::Good, fallback), t.good);
            assert_eq!(p.tone(RyeosTone::Warn, fallback), t.warn);
            assert_eq!(p.tone(RyeosTone::Danger, fallback), t.danger);
            assert_eq!(p.tone(RyeosTone::Accent, fallback), t.accent);
            assert_eq!(p.tone(RyeosTone::Neutral, fallback), fallback);
        }
    }

    fn catalogue() -> ThemeCatalogue {
        let themes = embedded_theme_ids()
            .map(|id| {
                let body = embedded_theme(id).unwrap();
                ThemeEntry {
                    theme_ref: format!("theme:ryeos/{id}"),
                    id: body.id,
                    title: body.title,
                    palette: body.palette,
                    surface_grounds: Default::default(),
                }
            })
            .collect();
        ThemeCatalogue {
            schema_version: THEME_CATALOGUE_CONTRACT.into(),
            themes,
            system: SystemThemes {
                dark: "theme:ryeos/night".into(),
                light: "theme:ryeos/paper".into(),
            },
            default: "theme:ryeos/night".into(),
        }
    }

    #[test]
    fn a_stored_preference_selects_its_palette_from_the_catalogue() {
        use super::for_preference;
        let catalogue = catalogue();
        let id =
            |stored, dark| for_preference(&catalogue, stored, dark).map(|theme| theme.id.as_str());
        assert_eq!(id("theme:ryeos/gruvbox", true), Some("gruvbox"));
        assert_eq!(id("theme:ryeos/paper", true), Some("paper"));
        assert_eq!(id("system", true), Some("night"));
        assert_eq!(id("system", false), Some("paper"));
        assert_eq!(id("gruvbox", true), None);
        assert_eq!(id("dark", true), None);
    }

    #[test]
    fn the_boot_theme_draws_until_a_theme_is_selected() {
        // No test selects a theme (the selection is process-wide), so the
        // theme in force is still the embedded boot theme.
        assert_eq!(Tokens::get().bg, tokens("night").bg);
        assert_eq!(super::current_theme_ref(), None);
        assert!(embedded("solarized").is_none());
    }

    #[test]
    fn missing_symbols_are_swapped_for_the_face_in_use() {
        assert_eq!(drawable("▍ working…", Face::Ui), "| working…");
        assert_eq!(drawable("plain", Face::Ui), "plain");
    }
}
