//! The words of the onboarding screens.
//!
//! The signed config `config:ryeos/ui/onboarding-wording` holds one entry per
//! step, keyed by the step's id. The step ids and their order are the signed
//! Surface's view list; this module decides neither. It verifies the config,
//! refuses an unknown field or an empty sentence, and returns the words as
//! the config wrote them, only for a principal that has an onboarding marker.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;

pub const CONFIG_REF: &str = "config:ryeos/ui/onboarding-wording";
const CONFIG_PATH: &str = "ryeos/ui/onboarding-wording.yaml";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepWording {
    pub title: String,
    pub paragraphs: Vec<String>,
    /// The label of the one action that leaves the step.
    #[serde(rename = "continue")]
    pub continue_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Wording {
    pub steps: BTreeMap<String, StepWording>,
}

/// Parse and check a verified config body: no unknown field, no empty
/// sentence, at least one paragraph per step.
pub fn wording_from_config(mut value: Value) -> Result<Wording, String> {
    let Some(object) = value.as_object_mut() else {
        return Err("onboarding wording is not a mapping".into());
    };
    for envelope in ["category", "version", "description"] {
        object.remove(envelope);
    }
    let wording: Wording =
        serde_json::from_value(value).map_err(|error| format!("onboarding wording: {error}"))?;
    for (id, step) in &wording.steps {
        let empty = step.title.trim().is_empty()
            || step.continue_label.trim().is_empty()
            || step.paragraphs.is_empty()
            || step
                .paragraphs
                .iter()
                .any(|paragraph| paragraph.trim().is_empty());
        if empty {
            return Err(format!(
                "onboarding wording step `{id}` has an empty sentence"
            ));
        }
    }
    Ok(wording)
}

/// The signed words, as the response block clients read under
/// `/onboarding_screen`.
pub fn load_wording(state: &AppState) -> Result<Value> {
    let value = super::ui_attention::load_signed_config(state, CONFIG_PATH, CONFIG_REF)?;
    let wording = wording_from_config(value).map_err(HandlerError::Internal)?;
    Ok(json!(wording))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped() -> Value {
        let path = ryeos_engine::test_support::workspace_root()
            .join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/onboarding-wording.yaml");
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_shipped_wording_names_the_four_steps_in_full() {
        let wording = wording_from_config(shipped()).unwrap();
        let ids: Vec<&str> = wording.steps.keys().map(String::as_str).collect();
        assert_eq!(ids, ["key", "node", "welcome", "workers"]);
    }

    #[test]
    fn the_first_appearance_of_each_term_is_explained() {
        let wording = wording_from_config(shipped()).unwrap();
        let text = |id: &str| wording.steps[id].paragraphs.join(" ");
        assert!(text("key").contains("operator of this node, the one who may"));
        assert!(text("key").contains("a vault, an encrypted store"));
        assert!(text("node").contains("A node is the program"));
    }

    #[test]
    fn an_unknown_field_and_an_empty_sentence_are_refused() {
        let mut with_extra = shipped();
        with_extra["steps"]["key"]["colour"] = json!("red");
        assert!(wording_from_config(with_extra).is_err());
        let mut empty = shipped();
        empty["steps"]["key"]["paragraphs"] = json!(["  "]);
        assert!(wording_from_config(empty).unwrap_err().contains("`key`"));
        let mut no_paragraph = shipped();
        no_paragraph["steps"]["node"]["paragraphs"] = json!([]);
        assert!(wording_from_config(no_paragraph).is_err());
    }
}
