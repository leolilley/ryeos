//! Shared RyeOs key map.
//!
//! This mirrors the browser RyeOs key handling so renderers do not grow
//! divergent product behavior. Platform adapters convert local key events into
//! `RyeosKeyEvent`; this module returns semantic RyeOs commands/events.

use serde::{Deserialize, Serialize};

use super::event::{FieldStepDirection, RyeosStackMoveDirection, RyeosUiEvent, RyeosUiIntent};
use super::timeline::RyeosTimelineEntryAction;
use crate::view_set::FocusDirection;

/// Descriptive help for this module's semantic matcher, not another keyboard registry.
pub fn shortcut_entries() -> Vec<super::view_model::RyeosShortcutEntryVm> {
    let entry =
        |category: &str, keys: &str, description: &str| super::view_model::RyeosShortcutEntryVm {
            category: category.to_string(),
            keys: keys.to_string(),
            description: description.to_string(),
        };
    vec![
        entry(
            "Move",
            "↑ / ↓",
            "Move the point through rows; else move focus",
        ),
        entry(
            "Move",
            "← / →",
            "Navigate field hierarchy, expand row/feed details, or move focus",
        ),
        entry(
            "Act",
            "Enter",
            "Activate the selected row; submit a non-filter input with text",
        ),
        entry(
            "Act",
            "Alt+Enter",
            "Interrupt-submit a focused non-filter input with text",
        ),
        entry(
            "Act",
            "Tab / ⇧Tab",
            "Cycle declared filter fields, accept completion, or cycle a declared route target",
        ),
        entry(
            "Act",
            "Esc",
            "Close the focused dialog; otherwise end field query, blur input, cancel a running thread, or close the view",
        ),
        entry(
            "Feed",
            "y / ⇧Y",
            "Copy the entry under the point as text / as its raw events",
        ),
        entry("Feed", "v", "Inspect the raw events behind the entry"),
        entry("Feed", "f", "Fold or unfold the cluster under the point"),
        entry("Feed", "r", "Retry a failed fetch in the focused view"),
        entry(
            "Feed",
            "a / d",
            "Answer the first pending ask with the key shown on its button",
        ),
        entry("Views", "Alt+←", "Return from a drill-in view"),
        entry(
            "Input",
            "type",
            "Edit only the focused View's declared input",
        ),
        entry(
            "Lenses",
            "Ctrl+K",
            "Open the configured presentation launcher",
        ),
        entry("Lenses", "Ctrl+← / →", "Switch view-set tab"),
        entry(
            "Move",
            "Ctrl+U / Ctrl+D",
            "Jump the focused rows by half a screen",
        ),
        entry("Layout", "Ctrl+↑ / ↓", "Move the focused tile in the stack"),
        entry("Layout", "Ctrl+⇧+arrows", "Resize the focused tile"),
        entry(
            "Layout",
            "Alt+M",
            "Promote the focused tile in a master-and-stack layout",
        ),
        entry(
            "Layout",
            "Alt+T / Alt+B",
            "Toggle the top / bottom presentation bar",
        ),
        entry(
            "App",
            "Alt+Q",
            "Close the focused view; its running work is unaffected",
        ),
        entry("App", "Ctrl+C", "Quit"),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RyeosKey {
    Char(char),
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Enter,
    Escape,
    Backspace,
    Tab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RyeosKeyModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RyeosKeyEvent {
    pub key: RyeosKey,
    pub modifiers: RyeosKeyModifiers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RyeosKeyContext {
    /// The attention overlay is open and takes the keys.
    pub overlay_open: bool,
    pub dialog_open: bool,
    /// The launcher is showing where a chosen view can land, and takes the
    /// place keys.
    pub launcher_places_open: bool,
    /// A rename was requested and no client has taken it: the core edits the
    /// name, so these keys are its.
    pub rename_open: bool,
    pub input_visible: bool,
    /// The focused view instance owns an input buffer.
    pub input_focused: bool,
    /// The focused input has a non-empty buffer. Plain Enter then submits
    /// (the chat convention) rather than activating a row — terminals
    /// can't reliably send Shift+Enter, so it can't be the only submit.
    pub input_has_text: bool,
    /// The focused input is a LIVE FILTER (feeds a source param, no submit
    /// target). Its buffer applies live, so Enter must still activate the
    /// focused row rather than submit — typing narrows, Enter opens.
    pub input_is_live_filter: bool,
    /// The focused live filter declares more than one target field, so Tab
    /// cycles which field it filters (status → kind → source).
    pub input_filter_fields: bool,
    /// The focused input declares a completion source.
    pub input_has_completion: bool,
    /// Completion would actually accept something right now for the focused
    /// buffer (cursor at end, leading single `/`, and a matching record).
    /// Cursor-aware so Tab never dispatches a no-op completion when it could
    /// instead cycle the route target.
    pub input_can_accept_completion: bool,
    /// The focused input's declared targeting capability, if any.
    pub input_target_cycle: Option<super::content::InputTargetCycle>,
    /// The head thread is mid-execution — esc interrupts it instead of
    /// closing the focused tile.
    pub head_thread_running: bool,
    /// The focused rows/table/timeline lens has an expandable selected point.
    pub focused_row_expandable: bool,
    /// The focused expandable point is currently open.
    pub focused_row_expanded: bool,
    /// The selected table row owns one or more hierarchy children.
    pub focused_tree_collapsible: bool,
    /// The selected hierarchy row currently hides those descendants.
    pub focused_tree_collapsed: bool,
    /// The focused timeline has an entry under the point.
    pub focused_timeline_entry: bool,
    /// The timeline point sits in a cluster that can be folded.
    pub focused_timeline_foldable: bool,
    /// The focused view's source fetch failed, so it can be retried.
    pub focused_source_failed: bool,
    /// The focused timeline's first pending ask has an answer a key cap
    /// names.
    pub focused_dock_answer: bool,
    /// Capabilities of the focused semantic field, if the focused instance is
    /// one. The keymap consumes capabilities rather than widget names or
    /// project roles, so every renderer gets the same actions.
    pub field: Option<RyeosFieldKeyContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RyeosFieldKeyContext {
    pub query_editing: bool,
    pub query_has_text: bool,
    pub group_collapsible: bool,
    pub group_collapsed: bool,
    pub has_parent: bool,
    pub has_child: bool,
    pub replay_previous: bool,
    pub replay_next: bool,
    pub replay_live: bool,
    pub replay_playing: bool,
    pub search_matches: bool,
    pub compare: bool,
    pub expand: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RyeosKeyCommand {
    CloseFocusedDialog,
    Ui {
        event: RyeosUiEvent,
    },
    MoveFocusedRowOrFocus {
        delta: i32,
        fallback_direction: FocusDirection,
    },
    MoveFocusedRowPage {
        direction: i32,
    },
    SetFocusedFieldGroupCollapsed {
        collapsed: bool,
    },
    MoveFocusedFieldHierarchy {
        parent: bool,
    },
    StepFocusedFieldCursor {
        direction: FieldStepDirection,
    },
    ToggleFocusedFieldPlayback,
    BeginFocusedFieldQuery,
    EndFocusedFieldQuery,
    InsertFocusedFieldQueryChar {
        ch: char,
    },
    DeleteFocusedFieldQueryChar,
    MoveFocusedFieldSearchMatch {
        delta: i32,
    },
    ToggleFocusedFieldCompare,
    ExpandFocusedField,
    Quit,
    Ignore,
}

/// The key hints for the focused context, in priority order, at most
/// [`MAX_KEY_HINTS`]. `keys` is display text in the shell's one notation; the
/// table sits beside the matcher and a test feeds every hint's keys through
/// [`ryeos_key_command`], so a hint cannot drift from the binding it names.
/// With retained lens frames the two back hints lead.
pub fn key_hints(retained_lens_frames: bool) -> Vec<super::view_model::RyeosKeyHintVm> {
    let back: &[(&str, &str)] = if retained_lens_frames {
        &[("⌫", "back"), ("alt+←", "back")]
    } else {
        &[]
    };
    let always: &[(&str, &str)] = &[
        ("ctrl+k", "open"),
        ("alt+o", "overlay"),
        ("alt+t/b", "bars"),
        ("ctrl+←/→", "tab"),
        ("ctrl+↑/↓", "move"),
        ("alt+r", "rename"),
    ];
    back.iter()
        .chain(always)
        .take(MAX_KEY_HINTS)
        .map(|(keys, word)| super::view_model::RyeosKeyHintVm {
            keys: (*keys).to_string(),
            word: (*word).to_string(),
        })
        .collect()
}

/// The key hints for the overlay sheet footer: move, open, acknowledge, close.
pub fn overlay_key_hints() -> Vec<super::view_model::RyeosKeyHintVm> {
    [
        ("↑/↓", "move"),
        ("enter", "open"),
        ("a", "acknowledge"),
        ("esc", "close"),
    ]
    .into_iter()
    .map(|(keys, word)| super::view_model::RyeosKeyHintVm {
        keys: keys.to_string(),
        word: word.to_string(),
    })
    .collect()
}

/// The most hints the status bar carries.
pub const MAX_KEY_HINTS: usize = 7;

pub fn ryeos_key_command(event: RyeosKeyEvent, context: RyeosKeyContext) -> RyeosKeyCommand {
    // The overlay key works over any Surface, in any state, whatever edges the
    // Surface hides.
    if let RyeosKey::Char(ch) = event.key
        && ch.eq_ignore_ascii_case(&'o')
        && event.modifiers.alt_only()
    {
        return ui(RyeosUiEvent::ToggleOverlay);
    }
    if context.overlay_open {
        return match event.key {
            RyeosKey::Escape if event.modifiers.none() => ui(RyeosUiEvent::ToggleOverlay),
            RyeosKey::ArrowUp if event.modifiers.none() => {
                ui(RyeosUiEvent::MoveOverlay { delta: -1 })
            }
            RyeosKey::ArrowDown if event.modifiers.none() => {
                ui(RyeosUiEvent::MoveOverlay { delta: 1 })
            }
            RyeosKey::Enter if event.modifiers.none() => ui(RyeosUiEvent::ActivateOverlay),
            RyeosKey::Char('c') if event.modifiers.ctrl_only() => RyeosKeyCommand::Quit,
            RyeosKey::Char(ch) if event.modifiers.none_or_shift() => {
                ui(RyeosUiEvent::ActivateOverlayKey { ch })
            }
            _ => RyeosKeyCommand::Ignore,
        };
    }
    if context.rename_open {
        return match event.key {
            RyeosKey::Escape if event.modifiers.none() => {
                ui(RyeosUiEvent::ResolveRename { title: None })
            }
            RyeosKey::Enter if event.modifiers.none() => ui(RyeosUiEvent::CommitRename),
            RyeosKey::Backspace if event.modifiers.none() => ui(RyeosUiEvent::RenameBackspace),
            RyeosKey::Char('c') if event.modifiers.ctrl_only() => RyeosKeyCommand::Quit,
            RyeosKey::Char(ch) if event.modifiers.none_or_shift() => {
                ui(RyeosUiEvent::RenameInsert { ch })
            }
            _ => RyeosKeyCommand::Ignore,
        };
    }
    if context.dialog_open && event.key == RyeosKey::Escape && event.modifiers.none() {
        return RyeosKeyCommand::CloseFocusedDialog;
    }
    // With the launcher's places showing, their keys choose one instead of
    // typing into the find line.
    if context.launcher_places_open
        && event.modifiers.none_or_shift()
        && let RyeosKey::Char(ch) = event.key
        && matches!(ch.to_ascii_lowercase(), 't' | 's')
    {
        return ui(RyeosUiEvent::ChooseLauncherPlace {
            key: ch.to_ascii_lowercase(),
        });
    }
    // Shell navigation remains available while a focused field edits its
    // query; that field owns ordinary characters, not the launcher chord.
    if let RyeosKey::Char(ch) = event.key
        && ch.eq_ignore_ascii_case(&'k')
        && (event.modifiers.ctrl_only() || event.modifiers.alt_only())
    {
        return ui(RyeosUiEvent::OpenLauncher);
    }
    if let Some(field) = context.field.filter(|field| field.query_editing) {
        return match event.key {
            RyeosKey::Escape if event.modifiers.none() => RyeosKeyCommand::EndFocusedFieldQuery,
            RyeosKey::Enter if event.modifiers.none_or_shift() => {
                RyeosKeyCommand::EndFocusedFieldQuery
            }
            RyeosKey::ArrowUp if event.modifiers.none() => {
                RyeosKeyCommand::MoveFocusedFieldSearchMatch { delta: -1 }
            }
            RyeosKey::ArrowDown if event.modifiers.none() => {
                RyeosKeyCommand::MoveFocusedFieldSearchMatch { delta: 1 }
            }
            RyeosKey::Backspace if event.modifiers.none() && field.query_has_text => {
                RyeosKeyCommand::DeleteFocusedFieldQueryChar
            }
            RyeosKey::Backspace if event.modifiers.none() => RyeosKeyCommand::EndFocusedFieldQuery,
            RyeosKey::Char(ch)
                if !event.modifiers.ctrl && !event.modifiers.alt && !event.modifiers.meta =>
            {
                RyeosKeyCommand::InsertFocusedFieldQueryChar { ch }
            }
            RyeosKey::Char('c') if event.modifiers.ctrl_only() => RyeosKeyCommand::Quit,
            _ => RyeosKeyCommand::Ignore,
        };
    }

    match event.key {
        RyeosKey::Char('n') if event.modifiers.alt_only() => intent(RyeosUiIntent::NewViewSet),
        // Alt+R renames the view set in front; with Shift, the Surface.
        RyeosKey::Char(c) if event.modifiers.alt_only() && c.eq_ignore_ascii_case(&'r') => {
            ui(RyeosUiEvent::RenameActive {
                surface: event.modifiers.shift || c.is_uppercase(),
            })
        }
        // Ctrl+K is the reliable view-overlay binding: a control char that
        // terminals and tmux pass straight through. Alt+K is kept for
        // environments that deliver it, but Alt/ESC combos are eaten by
        // tmux, so Ctrl+K is what we advertise.
        RyeosKey::Char(c)
            if (event.modifiers.ctrl_only() || event.modifiers.alt_only())
                && c.eq_ignore_ascii_case(&'k') =>
        {
            ui(RyeosUiEvent::OpenLauncher)
        }
        RyeosKey::Char(c) if event.modifiers.alt_only() && c.eq_ignore_ascii_case(&'q') => {
            intent(RyeosUiIntent::CloseFocused)
        }
        RyeosKey::Char(c) if event.modifiers.alt_only() && c.eq_ignore_ascii_case(&'m') => {
            intent(RyeosUiIntent::ToggleFocusedMaster)
        }
        RyeosKey::Char(c) if event.modifiers.alt_only() && c.eq_ignore_ascii_case(&'t') => {
            intent(RyeosUiIntent::ToggleTopStatusBar)
        }
        RyeosKey::Char(c) if event.modifiers.alt_only() && c.eq_ignore_ascii_case(&'b') => {
            intent(RyeosUiIntent::ToggleBottomStatusBar)
        }
        RyeosKey::Char(c)
            if event.modifiers.none()
                && c.eq_ignore_ascii_case(&'i')
                && context.input_visible
                && !context.input_focused =>
        {
            ui(RyeosUiEvent::FocusInput)
        }
        // Timeline entry actions act on the point, never while typing.
        RyeosKey::Char(c)
            if context.focused_timeline_entry
                && !context.input_focused
                && event.modifiers.none_or_shift()
                && c.eq_ignore_ascii_case(&'y') =>
        {
            let raw = event.modifiers.shift || c.is_uppercase();
            ui(RyeosUiEvent::TimelineEntry {
                action: if raw {
                    RyeosTimelineEntryAction::CopyRaw
                } else {
                    RyeosTimelineEntryAction::CopyText
                },
            })
        }
        RyeosKey::Char('v')
            if context.focused_timeline_entry
                && !context.input_focused
                && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::TimelineEntry {
                action: RyeosTimelineEntryAction::InspectRaw,
            })
        }
        RyeosKey::Char('f')
            if context.focused_timeline_foldable
                && !context.input_focused
                && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::ToggleTimelineFold)
        }
        RyeosKey::Char('r')
            if context.focused_source_failed
                && !context.input_focused
                && event.modifiers.none() =>
        {
            intent(RyeosUiIntent::Refresh)
        }
        // The key caps on a docked ask's buttons answer it; never while typing.
        RyeosKey::Char(c)
            if context.focused_dock_answer
                && !context.input_focused
                && event.modifiers.none_or_shift()
                && c.is_alphanumeric() =>
        {
            ui(RyeosUiEvent::AnswerDockAsk { ch: c })
        }
        RyeosKey::ArrowUp if event.modifiers.ctrl_only() => {
            move_focused_tile(RyeosStackMoveDirection::Up)
        }
        RyeosKey::ArrowDown if event.modifiers.ctrl_only() => {
            move_focused_tile(RyeosStackMoveDirection::Down)
        }
        RyeosKey::ArrowLeft if event.modifiers.ctrl_only() => {
            cycle_tab(RyeosStackMoveDirection::Up)
        }
        RyeosKey::ArrowRight if event.modifiers.ctrl_only() => {
            cycle_tab(RyeosStackMoveDirection::Down)
        }
        RyeosKey::Char('[') if event.modifiers.alt_only() => intent(RyeosUiIntent::CycleViewTab {
            direction: RyeosStackMoveDirection::Up,
        }),
        RyeosKey::Char(']') if event.modifiers.alt_only() => intent(RyeosUiIntent::CycleViewTab {
            direction: RyeosStackMoveDirection::Down,
        }),
        RyeosKey::ArrowLeft if event.modifiers.alt_only() => ui(RyeosUiEvent::PopLens),
        // Esc leaves a focused input first.
        RyeosKey::Escape if event.modifiers.none() && context.input_focused => {
            ui(RyeosUiEvent::BlurInput)
        }
        // Otherwise Esc interrupts a running head thread (chat convention); else it
        // closes the focused tile.
        RyeosKey::Escape if event.modifiers.none() && context.head_thread_running => {
            ui(RyeosUiEvent::InterruptHead)
        }
        RyeosKey::Escape if event.modifiers.none() => intent(RyeosUiIntent::CloseFocused),
        // Alt+Enter submits as a forceful INTERRUPT (cut the running thread's
        // in-flight cognition and redirect); plain Enter steers. Checked first so
        // the modifier wins over the plain-submit arm below.
        RyeosKey::Enter
            if context.input_focused
                && context.input_has_text
                && !context.input_is_live_filter
                && event.modifiers.alt_only() =>
        {
            ui(RyeosUiEvent::SubmitInputInterrupt)
        }
        // Plain Enter submits when you're typing in the input (chat
        // convention); Shift+Enter also submits where the terminal can
        // send it. An empty input lets plain Enter activate a row — as does a
        // live filter (it applies live; Enter opens the narrowed selection).
        RyeosKey::Enter
            if context.input_focused
                && context.input_has_text
                && !context.input_is_live_filter
                && (event.modifiers.none() || event.modifiers.shift_only()) =>
        {
            ui(RyeosUiEvent::SubmitInput)
        }
        RyeosKey::Enter
            if context.input_focused
                && !context.input_is_live_filter
                && event.modifiers.shift_only() =>
        {
            ui(RyeosUiEvent::SubmitInput)
        }
        RyeosKey::Enter if event.modifiers.none() => ui(RyeosUiEvent::ActivateFocused),
        RyeosKey::ArrowUp if event.modifiers.none() => RyeosKeyCommand::MoveFocusedRowOrFocus {
            delta: -1,
            fallback_direction: FocusDirection::Up,
        },
        RyeosKey::ArrowDown if event.modifiers.none() => RyeosKeyCommand::MoveFocusedRowOrFocus {
            delta: 1,
            fallback_direction: FocusDirection::Down,
        },
        RyeosKey::ArrowRight
            if event.modifiers.none()
                && context
                    .field
                    .is_some_and(|field| field.group_collapsible && field.group_collapsed) =>
        {
            RyeosKeyCommand::SetFocusedFieldGroupCollapsed { collapsed: false }
        }
        RyeosKey::ArrowLeft
            if event.modifiers.none()
                && context
                    .field
                    .is_some_and(|field| field.group_collapsible && !field.group_collapsed) =>
        {
            RyeosKeyCommand::SetFocusedFieldGroupCollapsed { collapsed: true }
        }
        RyeosKey::ArrowLeft
            if event.modifiers.none() && context.field.is_some_and(|field| field.has_parent) =>
        {
            RyeosKeyCommand::MoveFocusedFieldHierarchy { parent: true }
        }
        RyeosKey::ArrowRight
            if event.modifiers.none() && context.field.is_some_and(|field| field.has_child) =>
        {
            RyeosKeyCommand::MoveFocusedFieldHierarchy { parent: false }
        }
        RyeosKey::Char('[')
            if event.modifiers.none()
                && context.field.is_some_and(|field| field.replay_previous) =>
        {
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Previous,
            }
        }
        RyeosKey::Char(']')
            if event.modifiers.none() && context.field.is_some_and(|field| field.replay_next) =>
        {
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Next,
            }
        }
        RyeosKey::Char(c)
            if event.modifiers.none()
                && c.eq_ignore_ascii_case(&'l')
                && context.field.is_some_and(|field| field.replay_live) =>
        {
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Live,
            }
        }
        RyeosKey::Char(c)
            if event.modifiers.none()
                && c.eq_ignore_ascii_case(&'p')
                && context
                    .field
                    .is_some_and(|field| field.replay_playing || field.replay_next) =>
        {
            RyeosKeyCommand::ToggleFocusedFieldPlayback
        }
        RyeosKey::Char('/') if event.modifiers.none() && context.field.is_some() => {
            RyeosKeyCommand::BeginFocusedFieldQuery
        }
        RyeosKey::Char(c)
            if event.modifiers.none_or_shift()
                && c.eq_ignore_ascii_case(&'n')
                && context.field.is_some_and(|field| field.search_matches) =>
        {
            RyeosKeyCommand::MoveFocusedFieldSearchMatch {
                delta: if event.modifiers.shift { -1 } else { 1 },
            }
        }
        RyeosKey::Char(' ')
            if event.modifiers.none() && context.field.is_some_and(|field| field.compare) =>
        {
            RyeosKeyCommand::ToggleFocusedFieldCompare
        }
        RyeosKey::Char(c)
            if event.modifiers.none()
                && c.eq_ignore_ascii_case(&'e')
                && context.field.is_some_and(|field| field.expand) =>
        {
            RyeosKeyCommand::ExpandFocusedField
        }
        RyeosKey::Char(c) if event.modifiers.ctrl_only() && c.eq_ignore_ascii_case(&'u') => {
            RyeosKeyCommand::MoveFocusedRowPage { direction: -1 }
        }
        RyeosKey::Char(c) if event.modifiers.ctrl_only() && c.eq_ignore_ascii_case(&'d') => {
            RyeosKeyCommand::MoveFocusedRowPage { direction: 1 }
        }
        RyeosKey::ArrowRight
            if event.modifiers.none()
                && context.focused_tree_collapsible
                && context.focused_tree_collapsed =>
        {
            ui(RyeosUiEvent::SetTreeRowCollapsed { collapsed: false })
        }
        RyeosKey::ArrowRight
            if event.modifiers.none()
                && context.focused_row_expandable
                && !context.focused_row_expanded =>
        {
            ui(RyeosUiEvent::ExpandSelectedRow { expand: true })
        }
        RyeosKey::ArrowLeft
            if event.modifiers.none()
                && context.focused_row_expandable
                && context.focused_row_expanded =>
        {
            ui(RyeosUiEvent::ExpandSelectedRow { expand: false })
        }
        RyeosKey::ArrowLeft
            if event.modifiers.none()
                && context.focused_tree_collapsible
                && !context.focused_tree_collapsed =>
        {
            ui(RyeosUiEvent::SetTreeRowCollapsed { collapsed: true })
        }
        RyeosKey::ArrowLeft if event.modifiers.none() => focus(FocusDirection::Left),
        RyeosKey::ArrowRight if event.modifiers.none() => focus(FocusDirection::Right),
        RyeosKey::Backspace
            if context.input_focused && context.input_has_text && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::DeleteInputChar)
        }
        // Backspace with no text to edit steps back up the execution-drill
        // stack — the "return" from a step-in. A no-op at the top of the tree.
        RyeosKey::Backspace if event.modifiers.none() => ui(RyeosUiEvent::PopLens),
        // A live filter with multiple target fields owns Tab to cycle the field
        // (it has no completion or route-target, so Tab is otherwise free here).
        RyeosKey::Tab
            if context.input_focused && context.input_filter_fields && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::CycleFilterField { forward: true })
        }
        RyeosKey::Tab
            if context.input_focused
                && context.input_filter_fields
                && event.modifiers.shift_only() =>
        {
            ui(RyeosUiEvent::CycleFilterField { forward: false })
        }
        // Tab precedence (central interaction policy, capability + buffer
        // state — never a per-view keybinding):
        //   1. completion that can accept now (`/foo⇥`) wins;
        //   2. else route-chain targeting cycles (Tab fwd, Shift+Tab back);
        //   3. else a declared-but-not-acceptable completion is the fallback.
        RyeosKey::Tab
            if context.input_focused
                && context.input_can_accept_completion
                && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::CompleteInput)
        }
        RyeosKey::Tab
            if context.input_focused
                && context.input_target_cycle.is_some()
                && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::CycleInputTarget { forward: true })
        }
        RyeosKey::Tab
            if context.input_focused
                && context.input_target_cycle.is_some()
                && event.modifiers.shift_only() =>
        {
            ui(RyeosUiEvent::CycleInputTarget { forward: false })
        }
        RyeosKey::Tab
            if context.input_focused && context.input_has_completion && event.modifiers.none() =>
        {
            ui(RyeosUiEvent::CompleteInput)
        }
        RyeosKey::Char('c') if event.modifiers.ctrl_only() => RyeosKeyCommand::Quit,
        RyeosKey::Char(ch)
            if context.input_focused
                && !event.modifiers.ctrl
                && !event.modifiers.alt
                && !event.modifiers.meta =>
        {
            ui(RyeosUiEvent::InsertInputChar { ch })
        }
        _ => RyeosKeyCommand::Ignore,
    }
}

fn ui(event: RyeosUiEvent) -> RyeosKeyCommand {
    RyeosKeyCommand::Ui { event }
}

fn intent(intent: RyeosUiIntent) -> RyeosKeyCommand {
    ui(RyeosUiEvent::Activate { intent })
}

fn focus(direction: FocusDirection) -> RyeosKeyCommand {
    ui(RyeosUiEvent::FocusDirection { direction })
}

fn move_focused_tile(direction: RyeosStackMoveDirection) -> RyeosKeyCommand {
    intent(RyeosUiIntent::MoveFocusedTile { direction })
}

fn cycle_tab(direction: RyeosStackMoveDirection) -> RyeosKeyCommand {
    intent(RyeosUiIntent::CycleTab { direction })
}

impl RyeosKeyModifiers {
    fn none(self) -> bool {
        !self.ctrl && !self.alt && !self.meta && !self.shift
    }

    fn none_or_shift(self) -> bool {
        !self.ctrl && !self.alt && !self.meta
    }

    fn shift_only(self) -> bool {
        self.shift && !self.ctrl && !self.alt && !self.meta
    }

    fn alt_only(self) -> bool {
        self.alt && !self.ctrl && !self.meta
    }

    fn ctrl_only(self) -> bool {
        self.ctrl && !self.shift && !self.alt && !self.meta
    }
}

impl super::model::RyeosCore {
    /// Apply a resolved shared-keymap command to the core. This is the ONE
    /// interpretation of `RyeosKeyCommand` — the row-cursor walk, the
    /// focus fallback, and the overlay query edits live here so renderers
    /// cannot drift on what a command does. Platform adapters translate
    /// their native key events into `RyeosKeyEvent`, call
    /// [`ryeos_key_command`], and hand the command straight in; `Quit` is
    /// interpreted by the platform (terminal exits, browser leaves the key
    /// native) and is a no-op here, like `Ignore`.
    pub fn apply_key_command(&mut self, command: RyeosKeyCommand) -> Vec<super::RyeosEffect> {
        use super::{RyeosEvent, RyeosUiEvent};
        match command {
            RyeosKeyCommand::CloseFocusedDialog => {
                let Some(instance_key) = self.focused_view_instance_key() else {
                    return Vec::new();
                };
                // The second stage of the launcher closes before the sheet.
                if self.leave_launcher_stage(&instance_key) {
                    return Vec::new();
                }
                self.close_dialog(&instance_key)
            }
            RyeosKeyCommand::Ui { event } => self.dispatch(RyeosEvent::Ui { event }),
            RyeosKeyCommand::MoveFocusedRowOrFocus {
                delta,
                fallback_direction,
            } => self.move_focused_row_or_focus(delta, fallback_direction),
            RyeosKeyCommand::MoveFocusedRowPage { direction } => {
                let page = (self.runtime.viewport.height as i32 / 2).max(6);
                self.move_focused_row(direction.signum() * page).1
            }
            RyeosKeyCommand::SetFocusedFieldGroupCollapsed { collapsed } => {
                let Some((instance_key, field)) = focused_field(self) else {
                    return Vec::new();
                };
                let Some(group_id) =
                    selected_field_entity(&field).and_then(|entity| entity.group_id.clone())
                else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::SetFieldGroupCollapsed {
                        instance_key,
                        group_id,
                        collapsed,
                    },
                })
            }
            RyeosKeyCommand::MoveFocusedFieldHierarchy { parent } => {
                let Some((instance_key, field)) = focused_field(self) else {
                    return Vec::new();
                };
                let Some(selected) = selected_field_entity(&field) else {
                    return Vec::new();
                };
                let entity_id = if parent {
                    selected.parent_id.clone()
                } else {
                    field
                        .entities
                        .iter()
                        .find(|entity| entity.parent_id.as_deref() == Some(selected.id.as_str()))
                        .map(|entity| entity.id.clone())
                };
                let Some(entity_id) = entity_id else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::SetFieldSelection {
                        instance_key,
                        entity_id: Some(entity_id),
                    },
                })
            }
            RyeosKeyCommand::StepFocusedFieldCursor { direction } => {
                let Some(instance_key) = focused_field_instance(self) else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::StepFieldCursor {
                        instance_key,
                        direction,
                    },
                })
            }
            RyeosKeyCommand::ToggleFocusedFieldPlayback => {
                let Some((instance_key, field)) = focused_field(self) else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::SetFieldPlayback {
                        instance_key,
                        playing: !field.replay.playing,
                    },
                })
            }
            RyeosKeyCommand::BeginFocusedFieldQuery => {
                let Some(instance_key) = focused_field_instance(self) else {
                    return Vec::new();
                };
                if self.field_query_editing.as_ref() != Some(&instance_key) {
                    self.field_query_editing = Some(instance_key);
                    self.bump_generation();
                }
                Vec::new()
            }
            RyeosKeyCommand::EndFocusedFieldQuery => {
                if self.field_query_editing.take().is_some() {
                    self.bump_generation();
                }
                Vec::new()
            }
            RyeosKeyCommand::InsertFocusedFieldQueryChar { ch } => {
                self.edit_focused_field_query(|query| query.push(ch))
            }
            RyeosKeyCommand::DeleteFocusedFieldQueryChar => {
                self.edit_focused_field_query(|query| {
                    query.pop();
                })
            }
            RyeosKeyCommand::MoveFocusedFieldSearchMatch { delta } => {
                let Some(instance_key) = focused_field_instance(self) else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::MoveFieldSearchMatch {
                        instance_key,
                        delta,
                    },
                })
            }
            RyeosKeyCommand::ToggleFocusedFieldCompare => {
                let Some((instance_key, field)) = focused_field(self) else {
                    return Vec::new();
                };
                let Some(entity_id) = field.selected else {
                    return Vec::new();
                };
                self.dispatch(RyeosEvent::Ui {
                    event: RyeosUiEvent::ToggleFieldCompare {
                        instance_key,
                        entity_id,
                    },
                })
            }
            RyeosKeyCommand::ExpandFocusedField => {
                let Some((instance_key, field)) = focused_field(self) else {
                    return Vec::new();
                };
                let Some(selected) = selected_field_entity(&field) else {
                    return Vec::new();
                };
                let source = selected.source.clone();
                let root_id = selected.id.clone();
                let expansion = field
                    .expansions
                    .iter()
                    .find(|item| item.source == source && item.root_id == root_id);
                let event = match expansion {
                    Some(expansion) if expansion.can_continue => {
                        RyeosUiEvent::ContinueFieldExpansion {
                            instance_key,
                            source,
                            root_id,
                        }
                    }
                    Some(_) => return Vec::new(),
                    None => RyeosUiEvent::RequestFieldExpansion {
                        instance_key,
                        source,
                        root_id,
                    },
                };
                self.dispatch(RyeosEvent::Ui { event })
            }
            RyeosKeyCommand::Quit | RyeosKeyCommand::Ignore => Vec::new(),
        }
    }

    fn edit_focused_field_query(
        &mut self,
        edit: impl FnOnce(&mut String),
    ) -> Vec<super::RyeosEffect> {
        let Some((instance_key, field)) = focused_field(self) else {
            return Vec::new();
        };
        if self.field_query_editing.as_ref() != Some(&instance_key) {
            return Vec::new();
        }
        let mut query = field.search.query;
        edit(&mut query);
        self.dispatch(super::RyeosEvent::Ui {
            event: super::RyeosUiEvent::SetFieldQuery {
                instance_key,
                query,
            },
        })
    }

    /// Move the point within the focused list, falling back to a directional
    /// focus change when the focused lens has no selectable rows.
    fn move_focused_row_or_focus(
        &mut self,
        delta: i32,
        fallback_direction: FocusDirection,
    ) -> Vec<super::RyeosEffect> {
        use super::{RyeosEvent, RyeosUiEvent};
        let (handled, effects) = self.move_focused_row(delta);
        if handled {
            effects
        } else {
            self.dispatch(RyeosEvent::Ui {
                event: RyeosUiEvent::FocusDirection {
                    direction: fallback_direction,
                },
            })
        }
    }

    pub(crate) fn move_focused_row(&mut self, delta: i32) -> (bool, Vec<super::RyeosEffect>) {
        let Some(instance_key) = self.focused_view_instance_key() else {
            return (false, Vec::new());
        };
        let Some(view) = super::view_model::view_vm_for_instance(self, &instance_key) else {
            return (false, Vec::new());
        };
        let target = FocusedRowsTarget {
            instance_key,
            count_and_feed: selectable_of(&view),
        };
        let (count, is_feed) = target.count_and_feed;
        if count == 0 {
            return (false, Vec::new());
        }
        if matches!(
            view_local_for_instance(self, &target.instance_key),
            Some(crate::view_set::ViewLocalState::Field(_))
        ) {
            let effects = self.dispatch(super::RyeosEvent::Ui {
                event: super::RyeosUiEvent::MoveFieldSelection {
                    instance_key: target.instance_key,
                    delta,
                },
            });
            return (true, effects);
        }
        let current = self
            .stored_cursor_for(&target.instance_key)
            .min(count.saturating_sub(1));
        // The feed cursor is distance-from-bottom (0 = newest), so arrow-up
        // walks back into history — the opposite sense from a top-down row
        // list.
        let step = if is_feed { -delta } else { delta };
        let magnitude = step.unsigned_abs() as usize;
        let next = if step < 0 {
            current.saturating_sub(magnitude)
        } else {
            current
                .saturating_add(magnitude)
                .min(count.saturating_sub(1))
        };
        if next == current {
            return (false, Vec::new());
        }
        self.set_cursor_for(&target.instance_key, next);
        (true, Vec::new())
    }

    /// The focused view-instance's stored list cursor (row index, or feed
    /// distance-from-bottom). Both renderers store it the same way; the meaning
    /// is per-widget.
    fn stored_cursor_for(&self, instance_key: &crate::ids::RyeosViewInstanceKey) -> usize {
        match view_local_for_instance(self, instance_key) {
            Some(crate::view_set::ViewLocalState::GenericList { cursor, .. }) => *cursor,
            _ => 0,
        }
    }

    fn set_cursor_for(&mut self, instance_key: &crate::ids::RyeosViewInstanceKey, index: usize) {
        let Some(local) = view_local_for_instance_mut(self, instance_key) else {
            return;
        };
        let crate::view_set::ViewLocalState::GenericList { cursor, .. } = local else {
            return;
        };
        if *cursor != index {
            *cursor = index;
            self.bump_generation();
        }
    }
}

pub(crate) fn focused_field_key_context(
    core: &super::model::RyeosCore,
) -> Option<RyeosFieldKeyContext> {
    let (instance_key, field) = focused_field(core)?;
    let selected = selected_field_entity(&field);
    let group = selected
        .and_then(|entity| entity.group_id.as_deref())
        .and_then(|group_id| field.groups.iter().find(|group| group.id == group_id));
    let selected_id = selected.map(|entity| entity.id.as_str());
    let has_child = selected_id.is_some_and(|selected_id| {
        field
            .entities
            .iter()
            .any(|entity| entity.parent_id.as_deref() == Some(selected_id))
    });
    let compare = selected.is_some_and(|entity| {
        field.compare.contains(&entity.id)
            || entity.preview_ids.iter().any(|preview_id| {
                field
                    .previews
                    .iter()
                    .any(|preview| preview.id == *preview_id && preview.comparison_key.is_some())
            })
    });
    let expand = selected.is_some_and(|entity| {
        field
            .expansions
            .iter()
            .find(|item| item.source == entity.source && item.root_id == entity.id)
            .is_none_or(|item| item.can_continue)
    });
    Some(RyeosFieldKeyContext {
        query_editing: core.field_query_editing.as_ref() == Some(&instance_key),
        query_has_text: !field.search.query.is_empty(),
        group_collapsible: group.is_some(),
        group_collapsed: group.is_some_and(|group| group.collapsed),
        has_parent: selected.is_some_and(|entity| entity.parent_id.is_some()),
        has_child,
        replay_previous: field.replay.previous.is_some(),
        replay_next: field.replay.next.is_some(),
        replay_live: field.replay.mode != "live" && field.replay.live_head.is_some(),
        replay_playing: field.replay.playing,
        search_matches: !field.search.match_ids.is_empty(),
        compare,
        expand,
    })
}

fn selected_field_entity(
    field: &super::field::RyeosFieldVm,
) -> Option<&super::field::RyeosFieldEntityVm> {
    field
        .selected
        .as_deref()
        .and_then(|id| field.entities.iter().find(|entity| entity.id == id))
}

fn focused_field(
    core: &super::model::RyeosCore,
) -> Option<(crate::ids::RyeosViewInstanceKey, super::field::RyeosFieldVm)> {
    let instance_key = focused_field_instance(core)?;
    let (_, field) = super::view_model::field_vm_for_instance(core, &instance_key)?;
    Some((instance_key, field))
}

fn focused_field_instance(
    core: &super::model::RyeosCore,
) -> Option<crate::ids::RyeosViewInstanceKey> {
    let instance_key = core.focused_view_instance_key()?;
    matches!(
        view_local_for_instance(core, &instance_key),
        Some(crate::view_set::ViewLocalState::Field(_))
    )
    .then_some(instance_key)
}

struct FocusedRowsTarget {
    instance_key: crate::ids::RyeosViewInstanceKey,
    count_and_feed: (usize, bool),
}

fn view_local_for_instance<'a>(
    core: &'a super::model::RyeosCore,
    instance_key: &crate::ids::RyeosViewInstanceKey,
) -> Option<&'a crate::view_set::ViewLocalState> {
    core.mounted_local_state(instance_key)
}
fn view_local_for_instance_mut<'a>(
    core: &'a mut super::model::RyeosCore,
    instance_key: &crate::ids::RyeosViewInstanceKey,
) -> Option<&'a mut crate::view_set::ViewLocalState> {
    let local = core.mounted_local_state_mut(instance_key)?;
    if matches!(local, crate::view_set::ViewLocalState::None) {
        *local = initial_list_local_state();
    }
    Some(local)
}

fn initial_list_local_state() -> crate::view_set::ViewLocalState {
    crate::view_set::ViewLocalState::GenericList {
        cursor: 0,
        scroll: 0,
        collapsed: std::collections::BTreeSet::new(),
        timeline_folds: std::collections::BTreeMap::new(),
        expanded_rows: std::collections::BTreeSet::new(),
        collapsed_tree_rows: std::collections::BTreeSet::new(),
        changed_rows: std::collections::BTreeMap::new(),
    }
}

fn selectable_of(view: &super::view_model::RyeosViewVm) -> (usize, bool) {
    use super::view_model::RyeosViewVm;
    match view {
        RyeosViewVm::Rows {
            rows, total_rows, ..
        } => ((*total_rows).max(rows.len()), false),
        RyeosViewVm::Table {
            rows, total_rows, ..
        } => ((*total_rows).max(rows.len()), false),
        RyeosViewVm::Timeline { entries, .. } => (entries.len(), true),
        RyeosViewVm::Field { field } => (field.traversal.len(), false),
        // The point walks a flat top-down list: an expanded section's rows,
        // or a collapsed section's single header (so it stays re-expandable)
        // — matching the flat cursor the resolver projects selection from.
        RyeosViewVm::Sections { sections, .. } => {
            let points = sections
                .iter()
                .map(|section| {
                    if section.collapsed {
                        1
                    } else {
                        section.rows.len()
                    }
                })
                .sum();
            (points, false)
        }
        _ => (0, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(key: RyeosKey) -> RyeosKeyEvent {
        RyeosKeyEvent {
            key,
            modifiers: RyeosKeyModifiers::default(),
        }
    }

    fn ctrl(ch: char) -> RyeosKeyEvent {
        RyeosKeyEvent {
            key: RyeosKey::Char(ch),
            modifiers: RyeosKeyModifiers {
                ctrl: true,
                ..Default::default()
            },
        }
    }

    fn context(dialog_open: bool, input_visible: bool) -> RyeosKeyContext {
        RyeosKeyContext {
            dialog_open,
            input_visible,
            ..Default::default()
        }
    }

    /// Parse a hint's display keys (`ctrl+k`, `alt+t/b`, `ctrl+←/→`, `⌫`) into
    /// the events it names; `/` separates alternatives for the last key.
    fn events_of_hint(keys: &str) -> Vec<RyeosKeyEvent> {
        let (mods, last) = match keys.rsplit_once('+') {
            Some((mods, last)) => (mods, last),
            None => ("", keys),
        };
        let mut modifiers = RyeosKeyModifiers::default();
        for modifier in mods.split('+').filter(|part| !part.is_empty()) {
            match modifier {
                "ctrl" => modifiers.ctrl = true,
                "alt" => modifiers.alt = true,
                other => panic!("unknown modifier {other:?} in hint {keys:?}"),
            }
        }
        last.split('/')
            .map(|name| {
                let key = match name {
                    "←" => RyeosKey::ArrowLeft,
                    "→" => RyeosKey::ArrowRight,
                    "↑" => RyeosKey::ArrowUp,
                    "↓" => RyeosKey::ArrowDown,
                    "⌫" => RyeosKey::Backspace,
                    "enter" => RyeosKey::Enter,
                    "esc" => RyeosKey::Escape,
                    single if single.chars().count() == 1 => {
                        RyeosKey::Char(single.chars().next().unwrap())
                    }
                    other => panic!("unknown key {other:?} in hint {keys:?}"),
                };
                RyeosKeyEvent { key, modifiers }
            })
            .collect()
    }

    #[test]
    fn every_key_hint_maps_to_a_command_in_a_context_where_it_appears() {
        for retained in [false, true] {
            let hints = key_hints(retained);
            assert!(hints.len() <= MAX_KEY_HINTS);
            assert!(!hints.is_empty());
            for hint in hints {
                for event in events_of_hint(&hint.keys) {
                    assert_ne!(
                        ryeos_key_command(event, RyeosKeyContext::default()),
                        RyeosKeyCommand::Ignore,
                        "hint {:?} ({}) names a key the matcher ignores",
                        hint.keys,
                        hint.word
                    );
                }
            }
        }
    }

    #[test]
    fn dock_keys_answer_only_when_a_pending_ask_is_docked_and_nothing_is_typed() {
        let docked = RyeosKeyContext {
            focused_dock_answer: true,
            ..Default::default()
        };
        for ch in ['a', 'd', 'A', 'D'] {
            let event = RyeosKeyEvent {
                key: RyeosKey::Char(ch),
                modifiers: RyeosKeyModifiers::default(),
            };
            assert_eq!(
                ryeos_key_command(event, docked),
                ui(RyeosUiEvent::AnswerDockAsk { ch })
            );
            assert_eq!(
                ryeos_key_command(event, RyeosKeyContext::default()),
                RyeosKeyCommand::Ignore
            );
            let typing = RyeosKeyContext {
                input_focused: true,
                ..docked
            };
            assert_eq!(
                ryeos_key_command(event, typing),
                ui(RyeosUiEvent::InsertInputChar { ch })
            );
        }
        // Ctrl+D keeps paging the rows.
        let page = RyeosKeyEvent {
            key: RyeosKey::Char('d'),
            modifiers: RyeosKeyModifiers {
                ctrl: true,
                ..Default::default()
            },
        };
        assert_eq!(
            ryeos_key_command(page, docked),
            RyeosKeyCommand::MoveFocusedRowPage { direction: 1 }
        );
    }

    #[test]
    fn every_overlay_hint_maps_to_a_command_while_the_overlay_is_open() {
        let open = RyeosKeyContext {
            overlay_open: true,
            ..Default::default()
        };
        let hints = overlay_key_hints();
        assert!(hints.len() <= MAX_KEY_HINTS);
        assert_eq!(hints.len(), 4);
        for hint in hints {
            for event in events_of_hint(&hint.keys) {
                assert_ne!(
                    ryeos_key_command(event, open),
                    RyeosKeyCommand::Ignore,
                    "overlay hint {:?} ({}) names a key the matcher ignores",
                    hint.keys,
                    hint.word
                );
            }
        }
    }

    #[test]
    fn the_overlay_key_toggles_in_any_context_and_takes_the_keys_while_open() {
        let alt_o = RyeosKeyEvent {
            key: RyeosKey::Char('o'),
            modifiers: RyeosKeyModifiers {
                alt: true,
                ..Default::default()
            },
        };
        let toggle = RyeosKeyCommand::Ui {
            event: RyeosUiEvent::ToggleOverlay,
        };
        for context in [
            RyeosKeyContext::default(),
            RyeosKeyContext {
                dialog_open: true,
                ..Default::default()
            },
            RyeosKeyContext {
                overlay_open: true,
                ..Default::default()
            },
        ] {
            assert_eq!(ryeos_key_command(alt_o, context), toggle);
        }
        let open = RyeosKeyContext {
            overlay_open: true,
            ..Default::default()
        };
        assert_eq!(ryeos_key_command(key(RyeosKey::Escape), open), toggle);
        assert_eq!(
            ryeos_key_command(key(RyeosKey::ArrowDown), open),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::MoveOverlay { delta: 1 }
            }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Enter), open),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ActivateOverlay
            }
        );
    }

    #[test]
    fn back_hints_appear_only_with_retained_lens_frames() {
        let keys = |retained| -> Vec<String> {
            key_hints(retained)
                .into_iter()
                .map(|hint| hint.keys)
                .collect()
        };
        assert_eq!(
            keys(false),
            [
                "ctrl+k",
                "alt+o",
                "alt+t/b",
                "ctrl+←/→",
                "ctrl+↑/↓",
                "alt+r"
            ]
        );
        assert_eq!(&keys(true)[..2], ["⌫", "alt+←"]);
    }

    #[test]
    fn ctrl_u_and_ctrl_d_jump_rows_by_page() {
        assert_eq!(
            ryeos_key_command(ctrl('u'), context(false, true)),
            RyeosKeyCommand::MoveFocusedRowPage { direction: -1 }
        );
        assert_eq!(
            ryeos_key_command(ctrl('d'), context(false, true)),
            RyeosKeyCommand::MoveFocusedRowPage { direction: 1 }
        );
    }

    #[test]
    fn horizontal_arrows_fold_the_focused_tree_row_before_moving_focus() {
        let mut collapsed = context(false, false);
        collapsed.focused_tree_collapsible = true;
        collapsed.focused_tree_collapsed = true;
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::ArrowRight), collapsed),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::SetTreeRowCollapsed { collapsed: false }
            }
        ));

        let mut expanded = context(false, false);
        expanded.focused_tree_collapsible = true;
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::ArrowLeft), expanded),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::SetTreeRowCollapsed { collapsed: true }
            }
        ));
    }

    #[test]
    fn field_keys_resolve_to_renderer_neutral_semantic_commands() {
        let mut ctx = context(false, false);
        ctx.field = Some(RyeosFieldKeyContext {
            group_collapsible: true,
            replay_previous: true,
            replay_next: true,
            replay_live: true,
            search_matches: true,
            compare: true,
            expand: true,
            ..Default::default()
        });
        assert_eq!(
            ryeos_key_command(key(RyeosKey::ArrowLeft), ctx),
            RyeosKeyCommand::SetFocusedFieldGroupCollapsed { collapsed: true }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('[')), ctx),
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Previous
            }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char(']')), ctx),
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Next
            }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('l')), ctx),
            RyeosKeyCommand::StepFocusedFieldCursor {
                direction: FieldStepDirection::Live
            }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('/')), ctx),
            RyeosKeyCommand::BeginFocusedFieldQuery
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char(' ')), ctx),
            RyeosKeyCommand::ToggleFocusedFieldCompare
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('e')), ctx),
            RyeosKeyCommand::ExpandFocusedField
        );
    }

    #[test]
    fn field_query_editor_owns_text_and_match_navigation_until_closed() {
        let mut ctx = context(false, false);
        ctx.field = Some(RyeosFieldKeyContext {
            query_editing: true,
            query_has_text: true,
            search_matches: true,
            ..Default::default()
        });
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('x')), ctx),
            RyeosKeyCommand::InsertFocusedFieldQueryChar { ch: 'x' }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Backspace), ctx),
            RyeosKeyCommand::DeleteFocusedFieldQueryChar
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::ArrowDown), ctx),
            RyeosKeyCommand::MoveFocusedFieldSearchMatch { delta: 1 }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Escape), ctx),
            RyeosKeyCommand::EndFocusedFieldQuery
        );
    }

    #[test]
    fn left_closes_row_details_before_folding_its_tree_branch() {
        let mut ctx = context(false, false);
        ctx.focused_tree_collapsible = true;
        ctx.focused_row_expandable = true;
        ctx.focused_row_expanded = true;
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::ArrowLeft), ctx),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ExpandSelectedRow { expand: false }
            }
        ));
    }

    #[test]
    fn i_focuses_input_from_view_mode() {
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::Char('i')), context(false, true)),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::FocusInput
            }
        ));
    }

    #[test]
    fn escape_blurs_focused_input() {
        let mut ctx = context(false, true);
        ctx.input_focused = true;
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::Escape), ctx),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::BlurInput
            }
        ));
    }

    #[test]
    fn question_mark_types_into_focused_input() {
        let mut ctx = context(false, true);
        ctx.input_focused = true;
        assert!(matches!(
            ryeos_key_command(key(RyeosKey::Char('?')), ctx),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::InsertInputChar { ch: '?' }
            }
        ));
    }

    #[test]
    fn question_mark_does_not_type_when_input_is_not_focused() {
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('?')), context(false, true)),
            RyeosKeyCommand::Ignore
        );
    }

    #[test]
    fn configured_launcher_has_one_semantic_shortcut() {
        assert!(matches!(
            ryeos_key_command(ctrl('k'), context(false, false)),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::OpenLauncher
            }
        ));
        assert_eq!(
            ryeos_key_command(ctrl('p'), context(false, false)),
            RyeosKeyCommand::Ignore
        );
        let mut editing = context(false, false);
        editing.field = Some(RyeosFieldKeyContext {
            query_editing: true,
            query_has_text: true,
            ..Default::default()
        });
        assert!(matches!(
            ryeos_key_command(ctrl('k'), editing),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::OpenLauncher
            }
        ));
    }

    #[test]
    fn help_describes_declared_input_and_contextual_escape_from_the_same_owner() {
        let help = shortcut_entries();
        assert!(
            help.iter()
                .any(|entry| entry.keys == "Ctrl+K" && entry.description.contains("configured"))
        );
        assert!(
            !help
                .iter()
                .any(|entry| entry.description.contains("foot input")
                    || entry.description.contains("launcher groups"))
        );
        assert_eq!(
            ryeos_key_command(
                key(RyeosKey::Escape),
                RyeosKeyContext {
                    dialog_open: true,
                    ..Default::default()
                }
            ),
            RyeosKeyCommand::CloseFocusedDialog
        );
        assert!(matches!(
            ryeos_key_command(
                key(RyeosKey::Escape),
                RyeosKeyContext {
                    head_thread_running: true,
                    ..Default::default()
                }
            ),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::InterruptHead
            }
        ));
        assert!(matches!(
            ryeos_key_command(
                key(RyeosKey::Enter),
                RyeosKeyContext {
                    input_focused: true,
                    input_has_text: true,
                    ..Default::default()
                }
            ),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::SubmitInput
            }
        ));
        assert!(matches!(
            ryeos_key_command(
                key(RyeosKey::Enter),
                RyeosKeyContext {
                    input_focused: true,
                    input_has_text: true,
                    input_is_live_filter: true,
                    ..Default::default()
                }
            ),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ActivateFocused
            }
        ));
    }

    #[test]
    fn dialog_escape_is_exact_core_close_not_a_catalogue_command() {
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Escape), context(true, false)),
            RyeosKeyCommand::CloseFocusedDialog
        );
        assert!(!matches!(
            ryeos_key_command(key(RyeosKey::ArrowDown), context(true, false)),
            RyeosKeyCommand::CloseFocusedDialog
        ));
    }

    #[test]
    fn place_keys_choose_only_while_the_launcher_shows_its_places() {
        let places = RyeosKeyContext {
            dialog_open: true,
            input_focused: true,
            input_is_live_filter: true,
            launcher_places_open: true,
            ..Default::default()
        };
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('t')), places),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ChooseLauncherPlace { key: 't' }
            }
        );
        assert_eq!(
            ryeos_key_command(key(RyeosKey::Char('S')), places),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ChooseLauncherPlace { key: 's' }
            }
        );
        let typing = RyeosKeyContext {
            launcher_places_open: false,
            ..places
        };
        assert!(!matches!(
            ryeos_key_command(key(RyeosKey::Char('t')), typing),
            RyeosKeyCommand::Ui {
                event: RyeosUiEvent::ChooseLauncherPlace { .. }
            }
        ));
    }

    #[test]
    fn alt_r_renames_the_view_set_and_alt_shift_r_the_surface() {
        let alt = |ch: char, shift: bool| RyeosKeyEvent {
            key: RyeosKey::Char(ch),
            modifiers: RyeosKeyModifiers {
                alt: true,
                shift,
                ..Default::default()
            },
        };
        for (event, surface) in [(alt('r', false), false), (alt('R', true), true)] {
            assert_eq!(
                ryeos_key_command(event, RyeosKeyContext::default()),
                RyeosKeyCommand::Ui {
                    event: RyeosUiEvent::RenameActive { surface }
                }
            );
        }
    }
}
