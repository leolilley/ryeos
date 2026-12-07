//! Terminal renderer for the shared RyeOs view model.
//!
//! This is intentionally a renderer only: it consumes `RyeosViewModel`
//! and emits a terminal `TextSurface`. RyeOs state, intents, and
//! effects remain in `ryeos-client-base` so terminal and web share the
//! same product semantics.
//!
//! Layout of this module mirrors the renderer's planes: `theme` is the
//! only color authority (tone → palette; draw sites never invent
//! colors); `text` is width-aware string shaping; `primitives` are raw
//! surface ops; `chrome` is bars/frames; `widgets/*` is one file
//! per widget primitive;
//! `dialog`/`input` are compositions. This file orchestrates: layout
//! traversal, view dispatch.

mod chrome;
mod dialog;
mod input;
mod overlay;
mod primitives;
mod text;
mod theme;
mod widgets;

use ryeos_client_base::layout::Rect;
use ryeos_client_base::surface::view_sets::ViewSetPresentation;
use ryeos_client_base::text_surface::{Border, Style, TextSurface};
use ryeos_client_base::ui::view_model::{
    RyeosEdgeVm, RyeosLayoutNodeVm, RyeosSplitAxisVm, RyeosTextLineVm, RyeosViewModel, RyeosViewVm,
};

use crate::render_text;

use primitives::draw_lines;
use text::{display_width, truncate};
use theme::{BG, FG, tone_style};

pub struct RyeosTerminalRenderer {
    prev: Option<TextSurface>,
}

impl RyeosTerminalRenderer {
    pub fn new() -> Self {
        Self { prev: None }
    }

    pub fn render(
        &mut self,
        stdout: &mut impl std::io::Write,
        vm: &RyeosViewModel,
        width: u16,
        height: u16,
    ) -> std::io::Result<()> {
        let surface = build_surface(vm, width as usize, height as usize);
        render_text::render_text_surface(stdout, &surface, self.prev.as_ref(), 0, 0)?;
        self.prev = Some(surface);
        Ok(())
    }
}

fn build_surface(vm: &RyeosViewModel, width: usize, height: usize) -> TextSurface {
    let width = width.max(1);
    let height = height.max(1);
    let mut surface = TextSurface::new(width, height);
    surface.fill(Style::new().fg(FG).bg(BG));

    // There is no "home" mode. Bars and dialogs render in every state.
    // The switcher is the top line (under the status line when the Surface
    // puts that on top); the tabs, when shown, the line beneath. A Surface can
    // hide either bar. On a very short terminal the switcher gives its line to
    // the body first.
    let chrome = &vm.presentation.chrome;
    let status_shown =
        chrome.status_bar.visible && chrome.status_bar.edge != RyeosEdgeVm::Hidden && height >= 3;
    let status_top = status_shown && chrome.status_bar.edge == RyeosEdgeVm::Top;
    let switcher_shown = chrome.switcher.edge != RyeosEdgeVm::Hidden && height >= 4;
    let mut top_h = 0;
    if status_top {
        chrome::draw_status_bar(&mut surface, 0, vm);
        top_h += 1;
    }
    if switcher_shown {
        chrome::draw_switcher(&mut surface, top_h, vm);
        top_h += 1;
    }
    if chrome.top_bar.visible && height >= 3 + top_h {
        chrome::draw_tab_band(&mut surface, top_h, vm);
        top_h += 1;
    }
    let bottom_h = if status_shown && !status_top {
        chrome::draw_status_bar(&mut surface, height - 1, vm);
        1
    } else {
        0
    };
    let body_h = height.saturating_sub(top_h + bottom_h).max(1);
    let body = Rect::new(0, top_h as u16, width as u16, body_h as u16);
    if let Some(set) = vm.view_set.as_ref()
        && let Some(root) = set.root.as_ref()
    {
        // A page has no frames: its tiles stack, one blank row apart, with no
        // border; the focused tile's title carries a mark instead.
        let page = set.presentation == ViewSetPresentation::Page;
        let border = if page {
            None
        } else {
            theme::border_for(&vm.presentation.chrome.border)
        };
        // Compact density drops the blank row between a page's stacked tiles.
        let compact =
            vm.presentation.theme.density == ryeos_client_base::appearance::Density::Compact;
        draw_layout_node(
            &mut surface,
            body,
            root,
            border,
            Look { page, compact },
            vm.now_ms,
        );
    }

    // With neither bar drawn, the node's health keeps a dot in the bottom-right
    // corner, as the Rune client's does.
    if !status_shown && !switcher_shown && width >= 2 && height >= 2 {
        surface.draw_text(
            width - 2,
            height - 1,
            "●",
            tone_style(chrome::node_tone(vm)),
        );
    }

    // The overlay takes the whole screen, over any dialog.
    if vm.overlay.open {
        overlay::draw_overlay(&mut surface, vm);
        return surface;
    }

    if let Some(active_dialog) = vm.dialogs.first() {
        primitives::dim_surface(&mut surface);
        dialog::draw_dialog(&mut surface, active_dialog, vm.now_ms);
    }

    // A requested rename is edited on the last line, over whatever is there.
    if let Some(rename) = &vm.rename {
        let style = theme::style_selected();
        let y = height - 1;
        primitives::fill_line(&mut surface, 0, y, width, style);
        let field = format!("rename \u{203a} {}", rename.title);
        let field = truncate(&field, width.saturating_sub(1));
        surface.draw_text(0, y, &field, style);
        let cursor_x = display_width(&field);
        if cursor_x < width {
            surface.draw_char(cursor_x, y, ' ', Style::new().fg(BG).bg(FG));
        }
        let hint = "enter save \u{b7} esc cancel";
        let hint_x = width.saturating_sub(display_width(hint) + 1);
        if hint_x > cursor_x + 1 {
            surface.draw_text(hint_x, y, hint, style);
        }
    }

    surface
}

/// How the layout tree is drawn: as a page (no frames) and at what density.
#[derive(Clone, Copy)]
struct Look {
    page: bool,
    compact: bool,
}

fn draw_layout_node(
    surface: &mut TextSurface,
    rect: Rect,
    node: &RyeosLayoutNodeVm,
    border: Option<Border>,
    look: Look,
    now_ms: u64,
) {
    let page = look.page;
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    match node {
        RyeosLayoutNodeVm::Tile {
            instance_key,
            tile_id,
            focused,
            group_label,
            title,
            attachment_label,
            intents,
            view,
            chrome_hidden,
            background_transparent,
            input,
            tabs,
            authorship,
            ..
        } => {
            let rect = if tabs.len() > 1 && rect.h > 1 {
                let labels = tabs
                    .iter()
                    .map(|tab| {
                        if tab.active {
                            format!("[{}]", tab.title)
                        } else {
                            tab.title.clone()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("  ");
                surface.draw_text(
                    rect.x as usize,
                    rect.y as usize,
                    &truncate(&labels, rect.w as usize),
                    theme::style_fg(),
                );
                Rect::new(rect.x, rect.y + 1, rect.w, rect.h - 1)
            } else {
                rect
            };
            if *chrome_hidden && input.is_none() {
                if !background_transparent {
                    primitives::fill_rect(surface, rect, theme::style_fg());
                }
                draw_view(surface, rect, view, now_ms);
            } else {
                let title = match attachment_label {
                    Some(attachment) => {
                        format!("{} · {attachment}", group_label.as_deref().unwrap_or(title))
                    }
                    None => group_label.as_deref().unwrap_or(title).to_string(),
                };
                // A project-authored view says so after its title. The title is
                // one unstyled string drawn in the border, so the mark takes
                // the title's style rather than a dim one. The word `project`
                // is the plain key: no vocabulary mechanism reaches this draw
                // site. Drawn whenever authorship is present.
                let title = match authorship {
                    Some(authorship) => format!("{title} [project: {}]", authorship.mark_tail()),
                    None => title,
                };
                let title = page_title(&title, page, *focused);
                chrome::draw_tile(
                    surface,
                    rect,
                    instance_key,
                    tile_id,
                    *focused,
                    &title,
                    intents.len(),
                    view,
                    input.as_ref(),
                    border,
                    now_ms,
                );
            }
        }
        RyeosLayoutNodeVm::Split {
            axis,
            ratio,
            first,
            second,
        } => {
            let axis = if page {
                RyeosSplitAxisVm::Vertical
            } else {
                *axis
            };
            let (first_rect, second_rect) =
                split_rect_with(rect, axis, *ratio, look.compact && page);
            draw_layout_node(surface, first_rect, first, border, look, now_ms);
            if let Some(second_rect) = second_rect {
                draw_layout_node(surface, second_rect, second, border, look, now_ms);
            }
        }
    }
}

/// A tile's title as drawn: on a page, with no border to carry focus, the
/// focused tile's title starts with a mark.
fn page_title(title: &str, page: bool, focused: bool) -> String {
    if page && focused {
        format!("> {title}")
    } else {
        title.to_owned()
    }
}

/// Terminal split geometry — the concrete cell math for one split, pulled
/// out of `draw_layout_node` so it is pure and testable (Phase A of the
/// layout-plan roadmap). Returns the first child rect and the second
/// (`None` when it would be zero-sized). This encodes the CURRENT terminal
/// policy verbatim: round the split, a 1-cell gap once the axis dimension
/// exceeds 4, and the first child clamped to at least 1. The shared,
/// policy-parameterized resolver (Phase B) replaces this with this exact
/// behavior under a `GridPolicy` — these tests are its guard.
#[cfg(test)]
fn split_rect(rect: Rect, axis: RyeosSplitAxisVm, ratio: f32) -> (Rect, Option<Rect>) {
    split_rect_with(rect, axis, ratio, false)
}

/// `split_rect`, with no blank row between a vertical pair when `tight`.
fn split_rect_with(
    rect: Rect,
    axis: RyeosSplitAxisVm,
    ratio: f32,
    tight: bool,
) -> (Rect, Option<Rect>) {
    match axis {
        RyeosSplitAxisVm::Horizontal => {
            let first_w =
                ((rect.w as f32 * ratio).round() as u16).clamp(1, rect.w.saturating_sub(1).max(1));
            let gap = u16::from(rect.w > 4);
            let second_w = rect.w.saturating_sub(first_w + gap);
            let first = Rect::new(rect.x, rect.y, first_w, rect.h);
            let second =
                (second_w > 0).then(|| Rect::new(rect.x + first_w + gap, rect.y, second_w, rect.h));
            (first, second)
        }
        RyeosSplitAxisVm::Vertical => {
            let first_h =
                ((rect.h as f32 * ratio).round() as u16).clamp(1, rect.h.saturating_sub(1).max(1));
            let gap = u16::from(rect.h > 4 && !tight);
            let second_h = rect.h.saturating_sub(first_h + gap);
            let first = Rect::new(rect.x, rect.y, rect.w, first_h);
            let second =
                (second_h > 0).then(|| Rect::new(rect.x, rect.y + first_h + gap, rect.w, second_h));
            (first, second)
        }
    }
}

fn draw_view(surface: &mut TextSurface, mut rect: Rect, view: &RyeosViewVm, now_ms: u64) {
    let status = match view {
        RyeosViewVm::Rows { source_status, .. }
        | RyeosViewVm::Timeline { source_status, .. }
        | RyeosViewVm::Table { source_status, .. }
        | RyeosViewVm::Document { source_status, .. }
        | RyeosViewVm::Hero { source_status, .. } => source_status.as_ref(),
        _ => None,
    };
    if let Some(status) = status {
        if rect.h == 0 {
            return;
        }
        let prefix = if status.stale {
            "Last observation (stale) · "
        } else {
            ""
        };
        let message = format!("{prefix}{}: {}", status.state, status.message);
        draw_lines(surface, Rect { h: 1, ..rect }, &[message]);
        rect.y += 1;
        rect.h -= 1;
    }
    if let RyeosViewVm::Field { field } = view {
        widgets::field::draw_field(surface, rect, field);
        return;
    }
    if let RyeosViewVm::Timeline {
        entries,
        lane,
        dock,
        entry_indents,
        entry_arrived_at_ms,
        selected,
        entry_expandable,
        entry_expanded,
        entry_details,
        ..
    } = view
    {
        // The status lane and the docked asks close the feed; the lane's row
        // is reserved whether or not it has text.
        let foot = widgets::timeline::foot_rows(rect.h, dock.len());
        widgets::timeline::draw_foot(
            surface,
            Rect {
                y: rect.y + (rect.h - foot),
                h: foot,
                ..rect
            },
            lane.as_ref(),
            dock,
        );
        rect.h -= foot;
        widgets::timeline::draw_timeline(
            surface,
            rect,
            entries,
            widgets::timeline::TimelineEntryMeta {
                indents: entry_indents,
                arrived_at_ms: entry_arrived_at_ms,
                expandable: entry_expandable,
                expanded: entry_expanded,
                details: entry_details,
            },
            *selected,
            now_ms,
        );
        return;
    }
    if let RyeosViewVm::Rows { columns, rows, .. } = view {
        widgets::rows::draw_rows(surface, rect, columns, rows, now_ms);
        return;
    }
    if let RyeosViewVm::Sections { sections, .. } = view {
        widgets::sections::draw_sections(surface, rect, sections, now_ms);
        return;
    }
    if let RyeosViewVm::Table {
        columns,
        column_roles,
        rows,
        coverage,
        ..
    } = view
    {
        widgets::table::draw_table_with_roles(
            surface,
            rect,
            columns,
            column_roles,
            rows,
            coverage.as_ref(),
            now_ms,
        );
        return;
    }
    if let RyeosViewVm::Text {
        lines, position, ..
    } = view
    {
        draw_text_view(surface, rect, lines, *position);
        return;
    }
    if let RyeosViewVm::Document {
        path,
        content,
        truncated,
        ..
    } = view
    {
        let mut lines = vec![path.clone()];
        if *truncated {
            lines.push("[bounded preview]".to_string());
        }
        lines.extend(content.lines().map(str::to_owned));
        draw_lines(surface, rect, &lines);
        return;
    }
    if let RyeosViewVm::Hero { hero, .. } = view {
        draw_lines(surface, rect, &widgets::hero::hero_lines(hero));
        return;
    }
    let mut lines = Vec::new();
    match view {
        RyeosViewVm::Field { .. } => unreachable!("field views return above"),
        RyeosViewVm::Hero { .. } => unreachable!("hero views return above"),
        RyeosViewVm::Text { .. } => unreachable!("text views return above"),
        RyeosViewVm::Document { .. } => unreachable!("document views return above"),
        RyeosViewVm::Rows { .. } => unreachable!("rows views return above"),
        RyeosViewVm::Timeline { .. } => unreachable!("timeline views return above"),
        RyeosViewVm::Sections { .. } => unreachable!("sections views return above"),
        RyeosViewVm::Table { .. } => unreachable!("table views return above"),
        RyeosViewVm::Placeholder { title, message } => {
            lines.push(title.clone());
            lines.push(message.clone());
        }
        RyeosViewVm::RequiredSubject {
            title,
            input,
            facets,
            actions,
        } => {
            lines.push(title.clone());
            lines.push(format!("{input}: {}", facets.join(", ")));
            if !actions.is_empty() {
                lines.push("Ctrl+K: choose a source for this subject".into());
                lines.extend(
                    actions
                        .iter()
                        .map(|action| format!("  in launcher · {}", action.label)),
                );
            }
        }
    }
    draw_lines(surface, rect, &lines);
}

fn draw_text_view(
    surface: &mut TextSurface,
    rect: Rect,
    lines: &[RyeosTextLineVm],
    position: ryeos_client_base::ui::view_model::RyeosTextPositionVm,
) {
    if rect.w == 0 || rect.h == 0 || lines.is_empty() {
        return;
    }
    let width = rect.w as usize;
    let height = rect.h as usize;
    let anchor_y = (position.y * height.saturating_sub(1) as f32).round() as usize;
    let start_y = rect.y as usize + anchor_y.saturating_sub(lines.len() / 2);
    for (index, line) in lines.iter().enumerate() {
        let y = start_y + index;
        if y >= rect.y as usize + height {
            break;
        }
        let text = truncate(&line.text, width);
        let text_w = display_width(&text);
        let anchor_x = (position.x * width.saturating_sub(1) as f32).round() as usize;
        let local_x = anchor_x
            .saturating_sub(text_w / 2)
            .min(width.saturating_sub(text_w));
        let x = rect.x as usize + local_x;
        surface.draw_text(x, y, &text, tone_style(line.tone));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_client_base::text_surface::Attr;
    use ryeos_client_base::ui::model::{BrowserSession, BrowserViewport, RyeosCore};
    use ryeos_client_base::ui::view_model::build_view_model;
    use serde_json::json;

    // Characterization tests: these pin the CURRENT terminal split policy
    // so Phase B (the shared resolver) cannot silently change the TUI.
    #[test]
    fn a_focused_page_tile_marks_its_title_and_a_tiled_one_does_not() {
        assert_eq!(page_title("Activity", true, true), "> Activity");
        assert_eq!(page_title("Activity", true, false), "Activity");
        assert_eq!(page_title("Activity", false, true), "Activity");
    }

    #[test]
    fn split_rect_horizontal_rounds_with_one_cell_gap() {
        let (first, second) =
            split_rect(Rect::new(0, 0, 100, 10), RyeosSplitAxisVm::Horizontal, 0.6);
        // round(100 * 0.6) = 60; gap = 1 (w > 4); second = 100 - 60 - 1 = 39.
        assert_eq!((first.x, first.w), (0, 60));
        let second = second.expect("second child present");
        assert_eq!((second.x, second.w), (61, 39));
        // The pair plus the gap exactly fills the parent.
        assert_eq!(first.w + 1 + second.w, 100);
    }

    #[test]
    fn split_rect_vertical_rounds_with_one_cell_gap() {
        let (first, second) = split_rect(Rect::new(0, 0, 20, 30), RyeosSplitAxisVm::Vertical, 0.5);
        assert_eq!((first.y, first.h), (0, 15));
        let second = second.expect("second child present");
        assert_eq!((second.y, second.h), (16, 14));
    }

    #[test]
    fn split_rect_tiny_widths_do_not_overflow_or_drop_first() {
        for w in 1u16..=5 {
            let (first, second) =
                split_rect(Rect::new(0, 0, w, 4), RyeosSplitAxisVm::Horizontal, 0.6);
            assert!(
                first.w >= 1,
                "first child is always at least one cell (w={w})"
            );
            // No child escapes the parent bounds.
            assert!(first.x + first.w <= w);
            if let Some(second) = second {
                assert!(second.x + second.w <= w, "second stays in bounds (w={w})");
            }
        }
    }

    #[test]
    fn split_rect_drops_second_when_it_would_be_zero() {
        // w = 2: first_w = round(2*0.6)=1, gap=0 (w<=4), second = 2-1-0 = 1.
        // w = 1: first_w clamped to 1, gap=0, second = 1-1 = 0 -> None.
        let (_, second) = split_rect(Rect::new(0, 0, 1, 4), RyeosSplitAxisVm::Horizontal, 0.6);
        assert!(second.is_none(), "no zero-width second child");
    }

    fn surface_text(surface: &TextSurface) -> String {
        let mut out = String::new();
        for y in 0..surface.height {
            for x in 0..surface.width {
                let ch = surface.get(x, y).rune;
                out.push(if ch == '\0' { ' ' } else { ch });
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn unresolved_subject_labels_actions_as_launcher_only() {
        let mut surface = TextSurface::new(80, 8);
        let view = RyeosViewVm::RequiredSubject {
            title: "Subject required".into(),
            input: "thread".into(),
            facets: vec!["thread_id".into()],
            actions: vec![ryeos_client_base::ui::view_model::RyeosTileIntentVm {
                label: "Use selection in Development".into(),
                title: "Exact selected subject".into(),
                intent: ryeos_client_base::ui::RyeosUiIntent::OpenLauncher,
            }],
        };
        draw_view(&mut surface, Rect::new(0, 0, 80, 8), &view, 0);
        let text = surface_text(&surface);
        assert!(text.contains("Ctrl+K: choose a source for this subject"));
        assert!(text.contains("in launcher · Use selection in Development"));
    }

    #[test]
    fn the_tab_band_shows_words_with_the_current_one_reversed_and_kept_in_view() {
        let mut vm = build_view_model(&empty_center_core());
        let mut development = vm.presentation.chrome.top_bar.tabs[0].clone();
        development.number = 1;
        development.title = "Development".into();
        development.active = false;
        let mut review = development.clone();
        review.view_set_id = ryeos_client_base::ids::ViewSetId::new(999);
        review.number = 2;
        review.title = "Review".into();
        review.active = true;
        vm.presentation.chrome.top_bar.tabs = vec![development, review];

        let mut wide = TextSurface::new(90, 1);
        chrome::draw_tab_band(&mut wide, 0, &vm);
        let text = surface_text(&wide);
        assert!(text.contains("Development"));
        assert!(text.contains("Review"));
        assert!(!text.contains("01"), "tabs are bare words: {text}");
        assert!(text.find("Development") < text.find("Review"));
        assert!(text.trim_end().ends_with('+'), "the plus follows: {text}");
        let review_at = text.find("Review").unwrap();
        assert!(
            wide.get(review_at, 0).attr.contains(Attr::REVERSE),
            "the current tab is reversed"
        );

        for width in [1, 4, 9, 14] {
            let mut narrow = TextSurface::new(width, 1);
            chrome::draw_tab_band(&mut narrow, 0, &vm);
            assert_eq!(narrow.cells.len(), width);
            if width == 14 {
                assert!(
                    surface_text(&narrow).contains("Review"),
                    "the current tab stays in view"
                );
            }
        }
    }

    #[test]
    fn the_switcher_line_numbers_the_open_surfaces_and_reverses_the_current_one() {
        let vm = build_view_model(&empty_center_core());
        let mut line = TextSurface::new(80, 1);
        chrome::draw_switcher(&mut line, 0, &vm);
        let text = surface_text(&line);
        if let Some(current) = vm.session.surfaces.iter().find(|choice| choice.active) {
            let label = format!("{} {}", current.ordinal, current.title);
            let at = text.find(&label).expect("the current Surface is listed");
            assert!(line.get(at, 0).attr.contains(Attr::REVERSE));
            assert!(text.trim_end().ends_with('+'));
        } else {
            assert!(text.contains(&vm.session.title));
        }
    }

    #[test]
    fn the_status_line_keeps_the_keys_and_the_node_and_names_no_product() {
        let mut vm = build_view_model(&empty_center_core());
        vm.chrome.health_label = "rye".into();
        vm.presentation.chrome.status_bar.segments =
            vec![ryeos_client_base::ui::view_model::RyeosStatusSegmentVm {
                id: "long".into(),
                label: None,
                value: "X".repeat(100),
                tone: ryeos_client_base::ui::view_model::RyeosTone::Neutral,
                grow: false,
            }];
        vm.presentation.chrome.status_bar.key_hints =
            vec![ryeos_client_base::ui::view_model::RyeosKeyHintVm {
                keys: "KEY".into(),
                word: String::new(),
            }];
        let mut long = TextSurface::new(40, 1);
        chrome::draw_status_bar(&mut long, 0, &vm);
        let text = surface_text(&long);
        assert!(text.contains("KEY"), "{text}");
        assert!(text.contains("● rye"), "{text}");
        assert!(!text.contains("RyeOS"), "{text}");

        vm.presentation.chrome.status_bar.segments[0].value = "3".into();
        vm.presentation.chrome.status_bar.segments[0].label = Some("need you".into());
        let mut wide = TextSurface::new(80, 1);
        chrome::draw_status_bar(&mut wide, 0, &vm);
        let text = surface_text(&wide);
        assert!(text.contains("need you 3 | ● rye"), "{text}");

        // A long node label is cut at half the line; the keys keep their room.
        vm.chrome.health_label = "H".repeat(200);
        let mut long_health = TextSurface::new(40, 1);
        chrome::draw_status_bar(&mut long_health, 0, &vm);
        let text = surface_text(&long_health);
        assert!(text.contains("KEY"), "{text}");
        assert!(text.contains('…'), "{text}");
    }

    #[test]
    fn work_dots_project_marks_and_key_hints_read_on_the_bars() {
        use ryeos_client_base::ui::view_model::RyeosKeyHintVm;
        let mut vm = build_view_model(&empty_center_core());
        vm.presentation.chrome.status_bar.key_hints = vec![
            RyeosKeyHintVm {
                keys: "ctrl+k".into(),
                word: "open".into(),
            },
            RyeosKeyHintVm {
                keys: "alt+t/b".into(),
                word: "bars".into(),
            },
        ];
        let mut status = TextSurface::new(80, 1);
        chrome::draw_status_bar(&mut status, 0, &vm);
        assert!(
            surface_text(&status).contains("[ctrl+k] open  [alt+t/b] bars"),
            "{}",
            surface_text(&status)
        );

        {
            let template = vm
                .session
                .surfaces
                .first()
                .cloned()
                .expect("the test core has an open Surface");
            let mut home = template.clone();
            home.title = "Home".into();
            home.active = false;
            home.needs_you = Some(2);
            home.running = Some(1);
            let mut project = template;
            project.title = "ryeos".into();
            project.active = true;
            project.chip.authored_in_project = true;
            project.running = Some(0);
            vm.session.surfaces = vec![home, project];
            let mut line = TextSurface::new(80, 1);
            chrome::draw_switcher(&mut line, 0, &vm);
            let text = surface_text(&line);
            assert!(text.contains("Home ●"), "{text}");
            assert!(text.contains("ryeos·"), "{text}");
            assert!(
                !text.contains("ryeos· ●"),
                "a zero count draws no dot: {text}"
            );
            let dot = text.find('●').expect("a dot");
            let column = text[..dot].chars().count();
            assert_eq!(
                line.get(column, 0).fg,
                super::theme::WARN,
                "needing you wins"
            );
        }

        {
            let tab = vm
                .presentation
                .chrome
                .top_bar
                .tabs
                .first_mut()
                .expect("the test core has a view set");
            tab.running = Some(true);
            let title = tab.title.clone();
            let mut line = TextSurface::new(80, 1);
            chrome::draw_tab_band(&mut line, 0, &vm);
            assert!(surface_text(&line).contains(&format!("{title} ●")));
        }
    }

    #[test]
    fn a_surface_without_add_tab_has_no_plus_on_its_tab_line() {
        let mut vm = build_view_model(&empty_center_core());
        let mut line = TextSurface::new(80, 1);
        chrome::draw_tab_band(&mut line, 0, &vm);
        assert!(surface_text(&line).trim_end().ends_with('+'));
        vm.presentation.chrome.top_bar.add_tab = false;
        let mut line = TextSurface::new(80, 1);
        chrome::draw_tab_band(&mut line, 0, &vm);
        assert!(!surface_text(&line).contains('+'));
    }

    #[test]
    fn the_overlay_lists_its_sections_and_the_selected_rows_actions() {
        use ryeos_client_base::ui::event::RyeosUiIntent;
        use ryeos_client_base::ui::view_model::{RyeosOverlayActionVm, RyeosOverlayRowVm};
        let mut vm = build_view_model(&empty_center_core());
        let now = i64::try_from(vm.now_ms).unwrap_or(i64::MAX);
        let row = |title: &str, minutes: i64| RyeosOverlayRowVm {
            id: title.into(),
            title: title.into(),
            where_: "ryeos".into(),
            tone: ryeos_client_base::ui::view_model::RyeosTone::Warn,
            since_ms: now - minutes * 60_000,
            actions: vec![RyeosOverlayActionVm {
                keys: "a".into(),
                word: "acknowledge".into(),
                intent: RyeosUiIntent::ToggleTopStatusBar,
            }],
        };
        vm.overlay.open = true;
        vm.overlay.needs_you = vec![row("Approve the deploy", 4), row("Build failed", 130)];
        vm.overlay.needs_you_count = Some(2);
        vm.overlay.running_count = None;
        vm.overlay.selected = Some(0);
        let surface = build_surface(&vm, 80, 20);
        let text = surface_text(&surface);
        assert!(text.contains("OPEN SURFACES"), "{text}");
        assert!(text.contains("> ● Approve the deploy — ryeos"), "{text}");
        assert!(text.contains("[a] acknowledge"), "{text}");
        assert!(text.contains("Build failed — ryeos"), "{text}");
        assert!(text.contains("2h"), "{text}");
        assert!(
            !text.contains("4m"),
            "the selected row shows its actions: {text}"
        );
        assert!(text.contains("RUNNING"), "{text}");
        assert!(text.contains("unavailable"), "an unknown count: {text}");
        for hint in &vm.overlay.key_hints {
            assert!(
                text.contains(&format!("[{}] {}", hint.keys, hint.word)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_hidden_status_line_leaves_the_node_health_dot_on_the_switcher_line() {
        let mut vm = build_view_model(&empty_center_core());
        vm.presentation.chrome.status_bar.visible = false;
        for width in [4, 9, 20, 80] {
            let mut line = TextSurface::new(width, 1);
            chrome::draw_switcher(&mut line, 0, &vm);
            assert_eq!(line.get(width - 2, 0).rune, '●', "width {width}");
        }
        vm.presentation.chrome.status_bar.visible = true;
        let mut line = TextSurface::new(80, 1);
        chrome::draw_switcher(&mut line, 0, &vm);
        assert!(!surface_text(&line).contains('●'));
    }

    #[test]
    fn the_bars_fit_any_width_and_the_plus_survives_an_exact_fill() {
        let mut vm = build_view_model(&empty_center_core());
        vm.presentation.chrome.status_bar.key_hints =
            vec![ryeos_client_base::ui::view_model::RyeosKeyHintVm {
                keys: "ctrl+k".into(),
                word: "open".into(),
            }];
        for width in [1, 2, 4, 9, 20, 40] {
            for draw in [
                chrome::draw_switcher as fn(&mut TextSurface, usize, &RyeosViewModel),
                chrome::draw_tab_band,
            ] {
                let mut line = TextSurface::new(width, 1);
                draw(&mut line, 0, &vm);
                assert_eq!(line.cells.len(), width);
            }
            let mut status = TextSurface::new(width, 1);
            chrome::draw_status_bar(&mut status, 0, &vm);
            assert_eq!(status.cells.len(), width);
        }
        // One current tab, in widths around where it exactly fills the line.
        let mut only = vm.presentation.chrome.top_bar.tabs[0].clone();
        only.title = "Review".into();
        only.active = true;
        vm.presentation.chrome.top_bar.tabs = vec![only];
        for width in 8..16 {
            let mut line = TextSurface::new(width, 1);
            chrome::draw_tab_band(&mut line, 0, &vm);
            let text = surface_text(&line);
            assert!(text.trim_end().ends_with('+'), "width {width}: {text:?}");
        }
    }

    /// An admitted Surface with an empty center; a separate Shared Config
    /// owns the bottom input. Neither tab geometry nor focus grants a binding.
    fn empty_center_core() -> RyeosCore {
        let session = BrowserSession {
            session_id: "S-empty-center".to_string(),
            ui_binding_contract_revision: ryeos_client_base::UI_BINDING_CONTRACT_REVISION.into(),
            root_attachment_id: "shared-attachment".into(),
            binding_attachments: vec![ryeos_client_base::ui::UiBindingAttachment {
                named_items: Vec::new(),
                binding_attachment_id: "centre-attachment".into(),
                binding_generation: 1,
                binding_digest: "surface-binding".into(),
                root_ref: "surface:ryeos/ryeos/base".to_string(),
                root_generation: "surface-generation".into(),
                project_path: None,
                subject: ryeos_client_base::ui::UiBindingSubject::Projectless,
                posture: Default::default(),
                seat_project: ryeos_client_base::ui::UiSeatProject::Projectless,
                binding_request_bounds: ryeos_client_base::ui::UiBindingRequestBounds {
                    max_request_bytes: 4096,
                    max_input_bytes: 1024,
max_seat_append_bytes:64*1024,
},
                presentation: ryeos_client_base::presentation::UiCompositionPresentation::from_effective_surface(json!({
                "name": "ryeos-base",
                "version": "1.0.0",
                "views": {}
                })).unwrap(),
            }],
            ..Default::default()
        };
        let mut session = session;
        let surface_binding = ryeos_client_base::ui::binding::UiBindingAttachmentCoordinate {
            binding_attachment_id: "centre-attachment".into(),
            binding_generation: 1,
            binding_digest: "surface-binding".into(),
        };
        let shared = serde_json::from_value(json!({
            "binding_attachment_id":"shared-attachment", "binding_generation":2,
            "binding_digest":"shared-binding", "root_ref":"config:test/presentation",
            "root_generation":"shared-generation", "project_path":null, "subject":{"kind":"projectless"},
            "posture":"observation_only","seat_project":{"state":"projectless"}, "named_items": [], "binding_request_bounds":{"max_request_bytes":4096,"max_input_bytes":1024,"max_seat_append_bytes":65536},
            "presentation":{"definition":{"kind":"shared_presentation","config":{
                "category":"ui","shared_presentation":{"schema":2,"title":"Fixture","launcher":"launch",
                    "dialogs":[{"id":"launch","title":"Launch","view":"view:test/launch"}],
                    "capabilities":{"sources":[],"affordances":[]}}
            }}, "views":{
                "view:test/launch":{"widget":"text","body":"Fixture only"},
                "view:ryeos/input":{"widget":"text","input":{"id":"line","placeholder":"Ask or run a command","submit":"route"}}
            }}
        })).expect("actual Config descriptor fixture");
        session.binding_attachments.push(shared);
        let presentation_id = "11111111-1111-4111-8111-111111111111";
        let surface_instance_id = "22222222-2222-4222-8222-222222222222";
        let surface = session.binding_attachments[0]
            .presentation
            .definition
            .surface()
            .unwrap();
        let mount_manifest =
            ryeos_client_base::ui::composition_identity::UiSurfaceMountManifest::allocate(
                ryeos_client_base::ids::PresentationId::try_new(presentation_id).unwrap(),
                ryeos_client_base::ids::SurfaceInstanceId::try_new(surface_instance_id).unwrap(),
                1,
                surface
                    .to_mount_seeds()
                    .unwrap()
                    .into_iter()
                    .map(|seed| (seed, surface_binding.clone()))
                    .collect(),
                surface
                    .to_mount_seeds()
                    .unwrap()
                    .first()
                    .map(|seed| seed.id.as_str()),
            )
            .unwrap();
        session.presentations = vec![ryeos_client_base::ui::binding::UiPresentationMembership {
            presentation_id: presentation_id.into(),
            next_mount_id: mount_manifest.next_mount_id,
            initialization_digest: "a".repeat(64),
            root_binding: ryeos_client_base::ui::binding::UiBindingAttachmentCoordinate {
                binding_attachment_id: "shared-attachment".into(),
                binding_generation: 2,
                binding_digest: "shared-binding".into(),
            },
            thread_id: Some("fixture-seat".into()),
            chain_root_id: Some("fixture-chain".into()),
            surfaces: vec![ryeos_client_base::ui::binding::UiSurfaceMembership {
                saved_surface: None,
                surface_instance_id: surface_instance_id.into(),
                ordinal: 1,
                title: "ryeos-base".into(),
                binding: surface_binding,
                mount_manifest,
            }],
        }];
        let membership = &mut session.presentations[0];
        let initialization = ryeos_client_base::ui::presentation_initialization::UiPresentationInitialization {
            schema: 2,
            selection: ryeos_client_base::ui::presentation_initialization::UiPresentationInitialSelection::ConfiguredDefaults,
            presentation_id: presentation_id.into(),
            creation_request_id: "33333333-3333-4333-8333-333333333333".into(),
            root_binding: membership.root_binding.clone(),
            next_mount_id: membership.next_mount_id,
            surfaces: membership.surfaces.clone(),
            binding_attachments: session.binding_attachments.clone(),
        };
        initialization
            .validate()
            .expect("exact authored fixture initialization");
        membership.initialization_digest = initialization.digest().unwrap();
        let mut core = RyeosCore::new(session, presentation_id, BrowserViewport::default(), 0);
        // The signed row bound arrives with the coverage wording; rows are drawn
        // only once it has.
        core.data.coverage_wording = Some(ryeos_client_base::ui::dto::RyeosCoverageWordingDto {
            fallback: ryeos_client_base::ui::dto::RyeosWordingEntry {
                label: "This page's coverage is not known.".into(),
                tone: "none".into(),
            },
            states: Default::default(),
            reasons: Default::default(),
            limits: ryeos_client_base::ui::dto::RyeosCoverageLimitsDto {
                source_rows: Some(500),
            },
        });
        core.replay_seat_events([ryeos_client_base::ui::seat::SeatEvent {
            producer_engine_seq: None,
            seq: 0,
            kind: ryeos_client_base::ui::seat::SeatEventKind::PresentationInitialized(
                ryeos_client_base::ui::presentation_initialization::UiPresentationInitializationRecord {
                    operation_id: initialization.creation_request_id.clone(),
                    initialization,
                },
            ),
        }]);
        core.require_replayed_initialization()
            .expect("fixture initialization replay");
        core.dispatch(ryeos_client_base::ui::RyeosEvent::Ui {
            event: ryeos_client_base::ui::RyeosUiEvent::FocusInput,
        });
        core
    }

    fn launcher_row(
        id: &str,
        primary: &str,
        secondary: &str,
        meta: Option<&str>,
        launch: ryeos_client_base::ui::view_model::RyeosLaunchRowVm,
    ) -> ryeos_client_base::ui::view_model::RyeosRowVm {
        ryeos_client_base::ui::view_model::RyeosRowVm {
            id: id.into(),
            primary: primary.into(),
            secondary: Some(secondary.into()).filter(|text: &String| !text.is_empty()),
            meta: meta.map(Into::into),
            launch: Some(launch),
            ..Default::default()
        }
    }

    fn launch(
        group: &str,
        reason: Option<&str>,
        place: bool,
    ) -> ryeos_client_base::ui::view_model::RyeosLaunchRowVm {
        ryeos_client_base::ui::view_model::RyeosLaunchRowVm {
            group: group.into(),
            reason: reason.map(Into::into),
            place,
            staged: false,
        }
    }

    /// A two-tile set side by side, the left tile focused, drawn as `page`
    /// or tiled.
    fn two_tile_vm(presentation: ViewSetPresentation) -> RyeosViewModel {
        use ryeos_client_base::ui::view_model::{
            RyeosTextLineVm, RyeosTextPositionVm, RyeosTone, RyeosViewSetVm,
        };
        let id =
            ryeos_client_base::ids::PresentationId::try_new("11111111-1111-4111-8111-111111111111")
                .unwrap();
        let tile = |mount: &str, title: &str, focused: bool, line: &str| RyeosLayoutNodeVm::Tile {
            group_id: mount.into(),
            group_label: None,
            tabs: Vec::new(),
            instance_key: ryeos_client_base::ids::RyeosViewInstanceKey::shared_dialog(&id, mount)
                .unwrap(),
            tile_id: mount.into(),
            current: focused,
            focused,
            maximized: false,
            title: title.into(),
            attachment_label: None,
            supplement: None,
            intents: Vec::new(),
            view: Box::new(RyeosViewVm::Text {
                title: title.into(),
                lines: vec![RyeosTextLineVm {
                    text: line.into(),
                    tone: RyeosTone::Neutral,
                }],
                position: RyeosTextPositionVm { x: 0.0, y: 0.0 },
            }),
            chrome_hidden: false,
            background_transparent: false,
            input: None,
            authorship: None,
        };
        let mut vm = build_view_model(&empty_center_core());
        vm.presentation.chrome.border = "sharp".into();
        vm.view_set = Some(RyeosViewSetVm {
            view_set_id: ryeos_client_base::ids::ViewSetId::new(7),
            layout_guard: "guard".into(),
            split_min_ratio: 0.1,
            split_max_ratio: 0.9,
            root: Some(RyeosLayoutNodeVm::Split {
                axis: RyeosSplitAxisVm::Horizontal,
                ratio: 0.5,
                first: Box::new(tile("left", "Projects", true, "ryeos")),
                second: Box::new(tile("right", "Activity", false, "a running thread")),
            }),
            focused_tile: "left".into(),
            center_is_empty: false,
            tile_count: 2,
            lens_trail: Vec::new(),
            lens_label: None,
            presentation,
            scroll: false,
            sequence: None,
            step: None,
        });
        vm
    }

    #[test]
    fn a_page_stacks_its_tiles_without_borders_and_marks_the_focused_one() {
        // Any box-drawing character.
        let boxed = |c: char| ('\u{2500}'..='\u{257F}').contains(&c);
        for (width, height) in [(100, 30), (80, 24)] {
            let page = surface_text(&build_surface(
                &two_tile_vm(ViewSetPresentation::Page),
                width,
                height,
            ));
            let lines: Vec<&str> = page.lines().collect();
            let at = |needle: &str| {
                lines
                    .iter()
                    .position(|line| line.contains(needle))
                    .unwrap_or_else(|| panic!("{width}x{height}: no {needle:?} in\n{page}"))
            };
            // The focused tile's title carries the mark; the other does not.
            let focused = at("> Projects");
            let other = at("Activity");
            assert!(!lines[other].contains("> Activity"), "{width}x{height}");
            // Stacked: the second tile starts below the first, not beside it.
            assert!(other > focused, "{width}x{height}: tiles stack\n{page}");
            // No tile border anywhere between the two titles and the last tile line.
            for line in &lines[focused..=other] {
                assert!(
                    !line.chars().any(boxed),
                    "{width}x{height}: a page draws no border: {line:?}"
                );
            }
            // The same set tiled keeps its borders and its side-by-side tiles.
            let tiled = surface_text(&build_surface(
                &two_tile_vm(ViewSetPresentation::Tiled),
                width,
                height,
            ));
            assert!(tiled.chars().any(boxed), "tiled keeps borders");
            assert!(!tiled.contains("> Projects"), "tiled marks focus by colour");
            assert!(
                tiled
                    .lines()
                    .any(|line| line.contains("Projects") && line.contains("Activity")),
                "tiled draws the two tiles side by side\n{tiled}"
            );
        }
    }

    #[test]
    fn compact_density_drops_the_blank_row_between_page_tiles_and_only_there() {
        use ryeos_client_base::appearance::{Density, TextSize};
        let title_row = |vm: &RyeosViewModel, width, height| {
            let page = surface_text(&build_surface(vm, width, height));
            page.lines()
                .position(|line| line.contains("Activity"))
                .unwrap_or_else(|| panic!("no Activity title in\n{page}"))
        };
        for (width, height) in [(100, 30), (80, 24)] {
            let roomy = two_tile_vm(ViewSetPresentation::Page);
            let mut compact = two_tile_vm(ViewSetPresentation::Page);
            compact.presentation.theme.density = Density::Compact;
            assert_eq!(
                title_row(&compact, width, height) + 1,
                title_row(&roomy, width, height),
                "{width}x{height}: one blank row fewer"
            );
            // The text size is the person's terminal font: it changes nothing here.
            let mut large = two_tile_vm(ViewSetPresentation::Page);
            large.presentation.theme.text_size = TextSize::Large;
            assert_eq!(
                surface_text(&build_surface(&large, width, height)),
                surface_text(&build_surface(&roomy, width, height)),
                "{width}x{height}: text size is not drawn by the terminal"
            );
            // A tiled set keeps its gap whatever the density.
            let mut tiled = two_tile_vm(ViewSetPresentation::Tiled);
            let before = surface_text(&build_surface(&tiled, width, height));
            tiled.presentation.theme.density = Density::Compact;
            assert_eq!(before, surface_text(&build_surface(&tiled, width, height)));
        }
    }

    fn hero_page_vm() -> RyeosViewModel {
        use ryeos_client_base::ui::hero::{
            RyeosHeroActionVm, RyeosHeroNumeralState, RyeosHeroNumeralVm, RyeosHeroVm,
        };
        use ryeos_client_base::ui::view_model::RyeosViewSetVm;
        let id =
            ryeos_client_base::ids::PresentationId::try_new("11111111-1111-4111-8111-111111111111")
                .unwrap();
        let hero = RyeosHeroVm {
            eyebrow: "Project · 01 / 05".into(),
            title: "ryeos".into(),
            line: "next · local and 1 remote".into(),
            numerals: vec![
                RyeosHeroNumeralVm {
                    label: "Running".into(),
                    value: "3".into(),
                    state: RyeosHeroNumeralState::Present,
                },
                RyeosHeroNumeralVm {
                    label: "Spend today".into(),
                    value: "—".into(),
                    state: RyeosHeroNumeralState::Unavailable {
                        producer: "W-65".into(),
                        reason: "not on the project record yet".into(),
                    },
                },
            ],
            actions: vec![RyeosHeroActionVm {
                affordance_id: "open-project".into(),
                label: "Enter".into(),
                primary: true,
                key: Some("enter".into()),
                enabled: true,
                disabled_reason: None,
            }],
            quiet: String::new(),
            provenance: None,
            view_ref: "view:ryeos/home/hero".into(),
            record: serde_json::Value::Null,
        };
        let mut vm = build_view_model(&empty_center_core());
        vm.presentation.chrome.border = "sharp".into();
        vm.view_set = Some(RyeosViewSetVm {
            view_set_id: ryeos_client_base::ids::ViewSetId::new(7),
            layout_guard: "guard".into(),
            split_min_ratio: 0.1,
            split_max_ratio: 0.9,
            root: Some(RyeosLayoutNodeVm::Tile {
                group_id: "hero".into(),
                group_label: None,
                tabs: Vec::new(),
                instance_key: ryeos_client_base::ids::RyeosViewInstanceKey::shared_dialog(
                    &id, "hero",
                )
                .unwrap(),
                tile_id: "hero".into(),
                current: true,
                focused: true,
                maximized: false,
                title: "Project".into(),
                attachment_label: None,
                supplement: None,
                intents: Vec::new(),
                view: Box::new(RyeosViewVm::Hero {
                    title: "Project".into(),
                    source_status: None,
                    hero: Box::new(hero),
                }),
                chrome_hidden: false,
                background_transparent: false,
                input: None,
                authorship: None,
            }),
            focused_tile: "hero".into(),
            center_is_empty: false,
            tile_count: 1,
            lens_trail: Vec::new(),
            lens_label: None,
            presentation: ViewSetPresentation::Page,
            scroll: false,
            sequence: None,
            step: None,
        });
        vm
    }

    #[test]
    fn a_hero_draws_as_a_stacked_block_at_both_terminal_sizes() {
        let boxed = |c: char| ('\u{2500}'..='\u{257F}').contains(&c);
        for (width, height) in [(100, 30), (80, 24)] {
            let page = surface_text(&build_surface(&hero_page_vm(), width, height));
            let lines: Vec<&str> = page.lines().collect();
            let at = |needle: &str| {
                lines
                    .iter()
                    .position(|line| line.contains(needle))
                    .unwrap_or_else(|| panic!("{width}x{height}: no {needle:?} in\n{page}"))
            };
            let order = [
                at("Project · 01 / 05"),
                lines
                    .iter()
                    .position(|line| line.trim() == "ryeos")
                    .unwrap_or_else(|| panic!("{width}x{height}: no title line in\n{page}")),
                at("next · local and 1 remote"),
                at("3 Running  ·  — Spend today (W-65)"),
                at("▸ [Enter] Enter"),
            ];
            assert!(
                order.windows(2).all(|pair| pair[0] < pair[1]),
                "{width}x{height}: the hero's parts stack in order\n{page}"
            );
            for line in &lines {
                assert!(
                    !line.chars().any(boxed),
                    "{width}x{height}: no border: {line:?}"
                );
                assert!(
                    display_width(line) <= width,
                    "{width}x{height}: a line fits: {line:?}"
                );
            }
        }
    }

    fn launcher_vm(places: bool) -> RyeosViewModel {
        use ryeos_client_base::ui::view_model::RyeosDialogVm;
        let mut vm = build_view_model(&empty_center_core());
        let presentation =
            ryeos_client_base::ids::PresentationId::try_new("11111111-1111-4111-8111-111111111111")
                .unwrap();
        let mut rows = vec![
            launcher_row(
                "files",
                "Files",
                "The project's file tree",
                Some("rows"),
                launch("Project", None, false),
            ),
            launcher_row(
                "activity",
                "Activity",
                "The activity of one chain",
                None,
                launch("Project", Some("needs a selected thread"), false),
            ),
        ];
        rows[0].selected = !places;
        rows[1].kind = Some("unavailable".into());
        if places {
            let mut here = launcher_row(
                "here",
                "In this tile, as a tab",
                "",
                Some("\u{21b5}"),
                launch("Project", None, true),
            );
            here.selected = true;
            rows.push(here);
            rows.push(launcher_row(
                "tab",
                "New tab",
                "",
                Some("T"),
                launch("Project", None, true),
            ));
        }
        vm.dialogs = vec![RyeosDialogVm {
            instance_key: ryeos_client_base::ids::RyeosViewInstanceKey::shared_dialog(
                &presentation,
                "launch",
            )
            .unwrap(),
            title: "Launch".into(),
            description: None,
            note: None,
            launcher: true,
            view: RyeosViewVm::Rows {
                title: "Launch".into(),
                source_status: None,
                columns: Vec::new(),
                total_rows: rows.len(),
                provenance: None,
                affordance_hints: Vec::new(),
                rows,
            },
            input: None,
        }];
        vm
    }

    #[test]
    fn the_launcher_lists_titles_descriptions_and_reasons() {
        let text = surface_text(&build_surface(&launcher_vm(false), 100, 30));
        assert!(
            text.contains("Files  The project's file tree"),
            "title then its own description: {text}"
        );
        assert!(
            text.contains("Activity  needs a selected thread"),
            "an unavailable view says why, not what it shows: {text}"
        );
        assert!(!text.contains("Unavailable"), "{text}");
        assert!(
            !text.contains("New tab"),
            "no places before a choice: {text}"
        );
    }

    #[test]
    fn the_places_of_a_chosen_view_are_one_line_under_the_list() {
        let text = surface_text(&build_surface(&launcher_vm(true), 100, 30));
        let line = text
            .lines()
            .find(|line| line.contains("In this tile, as a tab"))
            .expect("the places line");
        assert!(
            line.contains("\u{21b5} In this tile, as a tab  T New tab"),
            "{line}"
        );
        assert!(
            !text
                .lines()
                .any(|other| other != line && other.contains("New tab")),
            "the places are not also list rows: {text}"
        );
    }

    #[test]
    fn a_requested_rename_is_edited_on_the_last_line() {
        let mut vm = build_view_model(&empty_center_core());
        vm.rename = Some(ryeos_client_base::ui::view_model::RyeosRenameVm {
            target: ryeos_client_base::ui::RyeosRenameTarget::ViewSet {
                view_set_id: ryeos_client_base::ids::ViewSetId::new(1),
            },
            title: "Work".into(),
        });
        let text = surface_text(&build_surface(&vm, 60, 10));
        let last = text.lines().nth(9).expect("the last line");
        assert!(last.starts_with("rename \u{203a} Work"), "{last}");
        assert!(last.contains("enter save"), "{last}");
    }
}
