//! A route that injects a workspace field its own request schema forbids can
//! never succeed: the bridge adds the field and then refuses the request.
//! This refuses such a profile when it is loaded, and the tests run it over
//! every shipped profile and schema set, so it cannot ship.

use std::collections::HashMap;

use anyhow::{Result, bail};
use serde_json::Value;

use super::StructuredSessionProfile;

/// Refuse the profile if a route's workspace field is absent from a request
/// schema that allows no other properties.
pub(super) fn refuse_forbidden_workspace_fields(
    profile: &StructuredSessionProfile,
    schemas: &HashMap<String, Value>,
) -> Result<()> {
    for route in &profile.routes {
        let Some(schema) = schemas.get(&route.request_schema) else {
            continue;
        };
        let closed = schema.get("additionalProperties") == Some(&Value::Bool(false));
        let properties = schema.get("properties").and_then(Value::as_object);
        for field in &route.workspace_fields {
            if closed && !properties.is_some_and(|properties| properties.contains_key(field)) {
                bail!(
                    "route `{}` injects workspace field `{field}` that its request schema `{}` does not allow",
                    route.id,
                    route.request_schema
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped(bundle: &str, worker: &str) -> (StructuredSessionProfile, HashMap<String, Value>) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../../bundles/{bundle}/.ryeos/workers/{worker}/lib/hosted"
        ));
        let profile = serde_json::from_slice(
            &std::fs::read(root.join("structured-session.profile.json")).expect("profile bytes"),
        )
        .expect("shipped profile decodes");
        let schemas = std::fs::read_dir(root.join("schema"))
            .expect("schema directory")
            .map(|entry| {
                let path = entry.expect("schema entry").path();
                let name = format!(
                    "schema/{}",
                    path.file_name().and_then(|name| name.to_str()).unwrap()
                );
                let value = serde_json::from_slice(&std::fs::read(&path).expect("schema bytes"))
                    .expect("schema is JSON");
                (name, value)
            })
            .collect();
        (profile, schemas)
    }

    #[test]
    fn every_shipped_profile_names_only_workspace_fields_its_schemas_allow() {
        for (bundle, worker) in [
            ("codex", "codex"),
            ("claude-code", "claude-code"),
            ("opencode", "opencode"),
        ] {
            let (profile, schemas) = shipped(bundle, worker);
            refuse_forbidden_workspace_fields(&profile, &schemas)
                .unwrap_or_else(|error| panic!("{bundle}: {error:#}"));
        }
    }

    #[test]
    fn a_start_route_that_injects_cwd_into_a_closed_schema_is_refused() {
        let (mut profile, schemas) = shipped("opencode", "opencode");
        let start = profile
            .routes
            .iter_mut()
            .find(|route| route.id == "session.start")
            .expect("the shipped profile has a start route");
        start.workspace_fields = vec!["cwd".to_owned()];
        let refused = refuse_forbidden_workspace_fields(&profile, &schemas)
            .expect_err("the planted route is refused")
            .to_string();
        assert!(
            refused.contains("session.start") && refused.contains("cwd"),
            "{refused}"
        );
    }
}
