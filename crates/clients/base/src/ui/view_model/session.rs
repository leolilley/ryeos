use serde::{Deserialize, Serialize};

use super::super::event::RyeosUiIntent;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct RyeosSessionVm {
    pub session_id: String,
    pub project_path: Option<String>,
    pub root_ref: String,
    pub title: String,
    pub surface_ordinal: Option<u64>,
    pub surfaces: Vec<RyeosSurfaceChoiceVm>,
    pub user_principal_id: Option<String>,
    pub posture: crate::ui::binding::UiEffectivePosture,
    /// The project the root seat states, as inert length-bounded text: the
    /// project's name, or the signed sentence for why it states none. Absent
    /// when the seat is bound to no project. Display only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_chip: Option<RyeosProjectChipVm>,
}

/// What the project chip draws.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosProjectChipVm {
    pub text: String,
    pub tone: super::RyeosTone,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosSurfaceChoiceVm {
    pub surface_instance_id: crate::ids::SurfaceInstanceId,
    pub ordinal: u64,
    pub title: String,
    pub active: bool,
    pub select_intent: RyeosUiIntent,
    pub rename_intent: Option<RyeosUiIntent>,
    pub close_intent: Option<RyeosUiIntent>,
    pub chip: RyeosSurfaceChipVm,
    /// Count of items in this Surface that need the user; None when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_you: Option<usize>,
    /// Count of runs in this Surface the user launched or follows; None when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<usize>,
}

/// The switcher chip for a Surface: the mark to draw and whether the Surface
/// is authored in a project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RyeosSurfaceChipVm {
    pub mark: RyeosChipMarkVm,
    pub authored_in_project: bool,
    /// The node key fingerprint the Key mark is drawn from; present only
    /// when the mark is Key and the node's fingerprint is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Which mark a Surface chip draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RyeosChipMarkVm {
    Grid,
    Key,
    #[default]
    Initial,
}
