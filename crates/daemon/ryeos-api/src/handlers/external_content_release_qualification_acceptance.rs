//! Operator release of one accepted remote qualification coordinate.
//!
//! Writes the tombstone that stops a profile generation from admitting the
//! coordinate again from the named attester and origin site. Idempotent: an
//! already released key returns the existing tombstone.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::operator_external_content::qualification_testimony::release_acceptance;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use serde::Deserialize;
use serde_json::Value;

use crate::registry::ServiceDescriptor;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub coordinate_id: String,
    pub attester_principal: String,
    pub origin_site_id: String,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let fingerprint =
        ryeos_app::operator_authority::require_local_configured_operator(&state, &ctx)?;
    let operator = format!("fp:{fingerprint}");
    tokio::task::spawn_blocking(move || {
        let now = lillux::time::iso8601_now();
        let released = release_acceptance(
            &state,
            &operator,
            &req.coordinate_id,
            &req.attester_principal,
            &req.origin_site_id,
            &now,
        )?;
        Ok(serde_json::to_value(released)?)
    })
    .await
    .context("qualification acceptance release task stopped")?
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:external-content/release-qualification-acceptance",
    endpoint: "external-content.release-qualification-acceptance",
    availability: ServiceAvailability::DaemonOnly,
    required_caps: &["ryeos.execute.service.external-content/release-qualification-acceptance"],
    handler: |params, ctx, state| {
        Box::pin(
            async move { handle(crate::handler_error::parse_request(params)?, ctx, state).await },
        )
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authored_service_schema_matches_the_typed_request() {
        let descriptor: serde_json::Value = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/services/external-content/release-qualification-acceptance.yaml"
        )))
        .unwrap();
        assert_eq!(descriptor["endpoint"], DESCRIPTOR.endpoint);
        assert_eq!(
            descriptor["required_caps"],
            serde_json::json!(DESCRIPTOR.required_caps)
        );
        assert_eq!(
            descriptor["schema"],
            serde_json::json!({
                "coordinate_id": "string",
                "attester_principal": "string",
                "origin_site_id": "string",
            })
        );
        let ok = serde_json::json!({
            "coordinate_id": "x",
            "attester_principal": "x",
            "origin_site_id": "x",
        });
        assert!(serde_json::from_value::<Request>(ok.clone()).is_ok());
        let mut unknown = ok;
        unknown["not_a_field"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Request>(unknown).is_err());
    }
}
