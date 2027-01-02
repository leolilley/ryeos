//! The `ask` node: a graph step that puts a question to a person and carries
//! on with the option they choose.

use std::collections::HashSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::GraphNode;

/// One answer a person may give: a literal id the graph reads back, and the
/// words the person sees.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskOption {
    pub id: String,
    pub label: String,
}

/// What an `ask` node asks. The prompt is rendered once when the question is
/// raised; how many options are allowed, and how long a prompt may be, is the
/// daemon's node policy, judged when the question is raised.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskSpec {
    pub prompt: String,
    pub options: Vec<AskOption>,
}

/// The shape of an `ask` node: its own fields, and none that belong to an
/// action.
pub(crate) fn validate_ask_node(name: &str, node: &GraphNode) -> Result<()> {
    let Some(ask) = &node.ask else {
        bail!("ask node `{name}` requires ask");
    };
    if node.action.is_some() {
        bail!("ask node `{name}` cannot declare action");
    }
    if node.cache_result {
        bail!("ask node `{name}` cannot cache a person's answer");
    }
    if !node.effects.is_live() {
        bail!("ask node `{name}` cannot declare a durable effect class");
    }
    if !node.env_requires.is_empty() {
        bail!("ask node `{name}` cannot declare inert env_requires");
    }
    if ask.prompt.trim().is_empty() {
        bail!("ask node `{name}` needs a prompt");
    }
    if ask.options.is_empty() {
        bail!("ask node `{name}` needs at least one option");
    }
    let mut ids = HashSet::new();
    for option in &ask.options {
        if option.id.trim().is_empty() || option.label.trim().is_empty() {
            bail!("ask node `{name}` has an option with no id or no label");
        }
        if !ids.insert(option.id.as_str()) {
            bail!("ask node `{name}` repeats option id `{}`", option.id);
        }
    }
    Ok(())
}
