use serde::{Deserialize, Serialize};

use super::super::event::RyeosUiIntent;

/// An ordinary admitted View mounted in the presentation's shared dialog region.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosDialogVm {
    pub instance_key: crate::ids::RyeosViewInstanceKey,
    pub title: String,
    /// The mounted View's own `description`, which a dialog may show as its
    /// note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The mounted View's authored `supplement.frame_detail`, which a dialog
    /// may show beside its find line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The View is the launcher's own list, drawn as the launcher sheet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub launcher: bool,
    pub view: super::RyeosViewVm,
    pub input: Option<super::RyeosInputVm>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosCommandChoice {
    pub label: String,
    pub hint: String,
    pub intent: RyeosUiIntent,
    pub secondary_intent: Option<RyeosUiIntent>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosShortcutEntryVm {
    pub category: String,
    pub keys: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosTileIntentVm {
    pub label: String,
    pub title: String,
    pub intent: RyeosUiIntent,
}
