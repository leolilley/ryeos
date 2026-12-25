//! `node.rename`: give the node a new name in its signed public identity
//! document. The operator's signed request is the authority, judged by the
//! one check against `ryeos.offline.node.rename`; the node key signs the new
//! document. A name is a label: nothing here or elsewhere judges trust by it.

use anyhow::{Context, Result};
use ryeos_node_runtime::node_name::validate_node_name;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::contract::RequestBody;
use super::table::HandlerContext;

/// Arguments of `node.rename`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameArguments {
    /// The new name, under the node-name format rule.
    pub node_name: String,
}

pub(super) fn validate_rename_request(request: &RequestBody) -> Result<()> {
    let arguments: RenameArguments = serde_json::from_value(request.arguments.clone())?;
    validate_node_name(&arguments.node_name)
}

/// Re-sign the public identity document with the requested name. The receipt
/// keeps the name it replaced, so an earlier name stays readable by whoever
/// signed the rename and by no one else.
pub(super) fn rename_node(ctx: &HandlerContext<'_>) -> Result<Value> {
    let arguments: RenameArguments = ctx.arguments()?;
    validate_node_name(&arguments.node_name)?;
    let path = ryeos_engine::trust::node_public_identity_path(ctx.app_root);
    let previous = ctx
        .node
        .write_renamed_public_identity(&path, &arguments.node_name)
        .context("re-sign the node's public identity with the new name")?;
    Ok(json!({
        "previous_node_name": previous,
        "node_name": arguments.node_name,
    }))
}
