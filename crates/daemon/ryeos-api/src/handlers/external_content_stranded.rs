//! The operator's list of project-product bindings that can no longer be used.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::registry::ServiceDescriptor;
use ryeos_app::external_content::stranded::{
    HeadDeclarations, ProjectBinding, ProjectStanding, StrandedReport, active_project_bindings,
    classify, head_declarations, project_standings,
};
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {}

pub async fn handle(_req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let report = tokio::task::spawn_blocking(move || report(&state, &ctx))
        .await
        .context("the stranded-binding listing panicked")??;
    Ok(serde_json::to_value(report)?)
}

fn report(state: &AppState, ctx: &HandlerContext) -> Result<StrandedReport> {
    let bindings = active_project_bindings(state, ctx)?;
    let standings = project_standings(
        state,
        bindings.iter().map(|binding| binding.project.clone()),
    )?;
    let mut heads: BTreeMap<String, HeadDeclarations> = BTreeMap::new();
    let mut listed = Vec::new();
    for binding in &bindings {
        let project = binding.project.to_string();
        let standing = standings
            .get(&project)
            .context("a bound project has no standing")?;
        if needs_head(binding, standing) && !heads.contains_key(&project) {
            let snapshot = standing
                .published_head
                .as_deref()
                .context("a judged project has no published head")?;
            heads.insert(project.clone(), read_head(state, ctx, binding, snapshot));
        }
        listed.extend(classify(binding, standing, heads.get(&project)));
    }
    Ok(StrandedReport {
        examined: bindings.len(),
        bindings: listed,
    })
}

/// Only a binding no earlier class settles needs its project's head read.
fn needs_head(binding: &ProjectBinding, standing: &ProjectStanding) -> bool {
    !binding.other_node
        && binding.authorizer_current
        && !standing.live_registered
        && standing.published_head.is_some()
}

fn read_head(
    state: &AppState,
    ctx: &HandlerContext,
    binding: &ProjectBinding,
    snapshot: &str,
) -> HeadDeclarations {
    let checkout = format!("external-content-stranded-{snapshot}");
    let context =
        match ryeos_executor::execution::project_source::resolve_read_only_snapshot_context(
            state,
            snapshot,
            PathBuf::new(),
            &checkout,
            ryeos_executor::execution::snapshot_reach::PinnedSnapshotNaming::RequestNamed {
                principal_id: &ctx.fingerprint,
                scope: crate::routes::response_modes::execute_mode::service_reach_scope(
                    state,
                    ctx,
                    DESCRIPTOR.service_ref,
                ),
            },
        ) {
            Ok(context) => context,
            Err(error) => {
                return HeadDeclarations::Unreadable(format!(
                    "materialize the published head: {error}"
                ));
            }
        };
    let Some(content) = context.pinned_materialization.as_ref() else {
        return HeadDeclarations::Unreadable(
            "the published head has no materialization proof".to_owned(),
        );
    };
    head_declarations(
        &context.request_engine,
        &context.effective_path,
        content,
        &binding.project,
        snapshot,
    )
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/stranded",
    endpoint: "external-content.stranded",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
